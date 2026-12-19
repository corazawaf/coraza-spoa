#!/bin/sh
# Copyright 2025 The OWASP Coraza contributors
# SPDX-License-Identifier: Apache-2.0

cd /workspace

# Revisited from https://github.com/corazawaf/coraza-proxy-wasm/blob/main/ftw/tests.sh

step=1
total_steps=1
max_retries=15 # Seconds for the server reachability timeout
host=${1:-haproxy}
health_url="http://${host}:8080"
log_file='/build/ftw-haproxy.log'

# Testing if the server is up. HAProxy answers before the Coraza SPOA is
# listening and denies with 500 until it can reach the agent, so any status
# other than 200 is retried until the timeout.
echo "[$step/$total_steps] Testing application reachability"
status_code="000"
while true; do
  status_code=$(curl --write-out "%{http_code}" --silent --output /dev/null "$health_url")
  if [[ "$status_code" -eq "200" ]]; then
    break
  fi
  let "max_retries--"
  if [[ "$max_retries" -eq 0 ]]; then
    echo "[Fail] Timeout waiting for status code 200 from ${health_url}, last status code was ${status_code}."
    echo "HAProxy Logs:" && cat "$log_file"
    exit 1
  fi
  echo -ne "[Wait] Got status code ${status_code} from $health_url, expected 200. Timeout: ${max_retries}s   \r"
  sleep 1
done
echo -e "\n[Ok] Got status code $status_code, expected 200. Ready to start."

FTW_CLOUDMODE=${FTW_CLOUDMODE:-false}

FTW_INCLUDE=$([ "${FTW_INCLUDE}" == "" ] && echo "" || echo "-i ${FTW_INCLUDE}")

/ftw run -d coreruleset/tests/regression/tests --config ftw.yml --show-failures-only --read-timeout=10s --max-marker-retries=50 --cloud=$FTW_CLOUDMODE $FTW_INCLUDE || exit 1
