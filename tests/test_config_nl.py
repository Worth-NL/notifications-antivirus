from app.config import Development, DevNL, ProdNL, TestNL, configs


def test_configs_maps_every_nl_deploy_environment():
    # notifynl-charts-private sets NOTIFY_ENVIRONMENT to one of these values
    # for every app in the fork (see templates/configmaps.yaml) -- a missing
    # key here silently falls back to the bare upstream Config (real-AWS SQS
    # defaults, no NL overrides) instead of raising, so this only guards
    # against a regression, not a startup crash. pytest.ini sets
    # NOTIFY_ENVIRONMENT=test locally (not testnl), so "test" must keep
    # resolving to TestNL too -- see tests/celery/test_nl_tasks.py and
    # tests/celery/test_tasks.py, which depend on the NL-specific
    # ANTIVIRUS_*/bucket config TestNL provides.
    assert configs["development"] is DevNL
    assert configs["test"] is TestNL
    assert configs["testnl"] is TestNL
    assert configs["production"] is ProdNL


def test_configs_does_not_shadow_upstream_development():
    assert configs["development"] is not Development


def test_nl_workers_exit_on_broker_connection_loss():
    # a worker that reconnects in-process stops polling SQS (celery/kombu#2768); Kubernetes restarts it instead
    for config in (DevNL, TestNL, ProdNL):
        assert config.CELERY["broker_connection_retry"] is False
        assert config.CELERY["broker_connection_retry_on_startup"] is True
        # scans stay acked late, so the scan in flight when a worker exits is redelivered
        assert config.CELERY["task_acks_late"] is True
