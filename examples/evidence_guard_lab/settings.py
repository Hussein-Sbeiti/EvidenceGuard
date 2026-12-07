"""Fake credentials only. The database is recreated in memory per request."""
secret = 'training-only-not-a-real-secret'
password = 'demo-password-only'
DEMO_USERS = [(1, 'alice', 'fake-alice-password'), (2, 'bob', 'fake-bob-password')]
