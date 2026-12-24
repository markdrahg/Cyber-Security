# Config for the lab currently being tested.
# Copy this file for each new lab and change the marked lines.

CONFIG = {
    # ---- target ----
    "url":          "MDD SITE URL/",
    "inject_in":    "cookie",          # cookie | query | body
    "inject_name":  "TrackingId",      # cookie/param name
    "base_value":   "TrackingId Here",
    "extra_cookies": {
        "session":  "session id here",
    },

    # ---- success detection ----
    "marker":       "Welcome Back",    # <-- the one line that changes most labs
    # "marker_regex": r"Welcome\s+back",  # alternative, if text varies
    # "marker_mode": "time",              # for time-based labs
    # "time_threshold": 4.0,

    # ---- injection context ----
    "prefix":       "'",               # quote that closes the original string
    "suffix":       "--",              # comment style
    "use_suffix":   False,

    # ---- extraction ----
    "username":     "administrator",
    "table":        "users",
    "password_col": "password",
    # "password_len": 20,              # omit -> auto-detect via LENGTH()
    # "length_upper": 100,             # upper bound for binary search
    # "charset": list(range(32, 127)), # printable ASCII (default)
    "binary_search": True,             # ~7 req/char instead of ~95
    "delay":        0.05,              # small pause so Burp keeps up
    "retries":      3,
}
