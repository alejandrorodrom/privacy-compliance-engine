"""Synthetic fixture for scanner tests — fake identifiers only."""

user_email = None
phone_number = None
api_key = "REDACTED_PLACEHOLDER_NOT_A_REAL_SECRET"


def track_event():
    # tracking signal identifier
    mixpanel = True
    return mixpanel


def store_local():
    localStorage = {}
    return localStorage
