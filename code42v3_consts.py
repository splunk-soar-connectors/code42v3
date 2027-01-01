# This source file is code42v3_consts.py.
#
# Copyright (c) 2025-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

# max_results default value
MAX_RESULTS_DEFAULT = 50

# results per page
RESULTS_PER_PAGE = 50

# default page size
PAGE_SIZE = 10000

DEFAULT_CONTAINER_COUNT = 1
DEFAULT_ARTIFACT_COUNT = 10
MAX_POLL_SESSIONS = 10000
MAX_POLL_EVENTS = 10000
MAX_POLL_EVENT_PAGES = 200
MAX_POLL_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_POLL_TOTAL_RESPONSE_BYTES = 100 * 1024 * 1024
MAX_AUTH_RESPONSE_BYTES = 1024 * 1024
POLL_SESSION_PAGE_SIZE = 50
POLL_WINDOW_SEARCH_STEPS = 48

# hunt file download limits
HUNT_FILE_DOWNLOAD_CHUNK_SIZE = 64 * 1024
MAX_HUNT_FILE_BYTES = 50 * 1024 * 1024


# integer validation constants
CODE42V3_VALID_INT_MSG = "Please provide a valid integer value in the '{param}' action parameter"
CODE42V3_NON_NEG_INT_MSG = (
    "Please provide a valid non-negative integer value in the '{param}' action parameter"
)
CODE42V3_NON_NEG_NON_ZERO_INT_MSG = (
    "Please provide a valid non-zero positive integer value in '{param}' action parameter"
)
CODE42V3_CASE_NUM_KEY = "case_number"
CODE42V3_MAX_RESULTS_KEY = "max_results"
CODE42V3_ROLE_ID_KEY = "role_id"

# value_list validation constants
CODE42V3_VALUE_LIST_ERR_MSG = (
    "Please provide a valid value in the '{}' action parameter. Expected values are {}"
)

CODE42V3_CASE_NUM_KEY = "case_number"
CODE42V3_MAX_RESULTS_KEY = "max_results"
