import os

from elasticsearch import Elasticsearch


def get_elasticsearch_client():
    url = os.getenv("ELASTICSEARCH_URL")
    api_key = os.getenv("ELASTICSEARCH_API_KEY")

    if not url:
        raise RuntimeError("Elasticsearch is not configured")

    if not url.startswith("https://"):
        raise RuntimeError("HTTPS Elasticsearch URL required")

    if not api_key:
        raise RuntimeError("Elasticsearch API key required")

    return Elasticsearch(
        url,
        api_key=api_key,
        verify_certs=True,
        request_timeout=10,
        max_retries=1
    )


def index_security_event(event):
    client = get_elasticsearch_client()

    try:
        return client.index(
            index="cybershield-events",
            id=event["fingerprint"],
            document=event
        )
    finally:
        client.close()


def search_security_events(text, limit=50):
    client = get_elasticsearch_client()

    try:
        result = client.search(
            index="cybershield-events",
            size=min(max(limit, 1), 200),
            query={
                "multi_match": {
                    "query": text,
                    "fields": [
                        "title",
                        "source",
                        "event_type",
                        "severity"
                    ]
                }
            }
        )

        return [
            hit["_source"]
            for hit in result["hits"]["hits"]
        ]
    finally:
        client.close()
