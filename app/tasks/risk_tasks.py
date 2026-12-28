from app.core.celery_app import celery_app
from app.modules.risk_engine.scorer import calculate_risk
from app.modules.correlation.engine import correlate_events


@celery_app.task(name="cybershield.calculate_risk")
def calculate_risk_task(payload):
    return calculate_risk(**payload)


@celery_app.task(name="cybershield.correlate_events")
def correlate_events_task(events):
    return correlate_events(events)
