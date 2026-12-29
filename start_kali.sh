#!/bin/sh
# Copyright (c) 2026 NexShare. All rights reserved.
cd "$(dirname "$0")" && exec python3 server.py "$@"
