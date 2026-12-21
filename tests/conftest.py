import os

os.environ["CYBERSEV_SKIP_STARTUP_INIT"] = "1"

from backend.app.core.config import settings

# Prevent test-client suites from hitting the 60 req/min rate limit across 100+ tests
settings.RATE_LIMIT_REQUESTS = 10000
