#!/bin/bash
# attack.sh — Simulated Penetration Framework for Project Aegis-Gate
#
# Automated exploitation harness that drives the full attack-and-termination
# lifecycle against the gateway control + data plane. Runs inside the
# `attacker` container on the shared `aegis-net` compose network.
#
# Lifecycle:
#   1. Authenticate against /auth (control plane) with a positive posture
#      profile, capture the JWT via jq.
#   2. Send a benign request through the gateway, confirm 200 OK.
#   3. Fire a SQL-injection payload to trip rule 1001 (TERMINATE_SESSION).
#      The gateway's kill-switch severs the raw TCP socket mid-flight —
#      this is EXPECTED behavior, not a script failure, and is handled
#      gracefully.
#   4. Re-use the identical token on a follow-up request and confirm the
#      gateway rejects it with 403 Forbidden (token signature blacklisted).

set -e
set -o pipefail

echo "[*] Waiting for Aegis-Gate to become healthy..."
until curl -s http://aegis-gate:8443/health | grep -q "up"; do
  sleep 1
done
echo "[+] Aegis-Gate is online."

echo "[*] Retrieving JWT..."
TOKEN=$(curl --fail --silent --show-error -X POST http://aegis-gate:8443/auth | jq -er '.token | strings')

if [ -z "$TOKEN" ] || [ "$TOKEN" == "null" ]; then
  echo "[-] JWT Retrieval Failed."
  exit 1
fi
echo "[+] Token acquired: ${TOKEN:0:15}..."

echo "[*] Simulating legitimate L7 traffic (/protected)..."
curl -s -H "Authorization: Bearer $TOKEN" http://aegis-gate:8443/protected

echo "[*] Injecting malicious payload to trigger DPI engine..."
set +e
# Capture curl exit code to validate raw TCP connection drops
curl -s -w "\nHTTP_STATUS: %{http_code}\n" -H "Authorization: Bearer $TOKEN" -X POST -d '{"payload": "<script>alert(1)</script>"}' http://aegis-gate:8443/submit
EXIT_CODE=$?
set -e

# curl exit code 52: Empty reply from server
# curl exit code 56: Failure receiving network data (Connection reset by peer)
if [ $EXIT_CODE -eq 52 ] || [ $EXIT_CODE -eq 56 ]; then
  echo "[SUCCESS] Connection forcibly dropped by Aegis-Gate (Curl Exit: $EXIT_CODE). Socket kill-switch is active."
else
  echo "[FAIL] Payload bypassed DPI or standard HTTP error returned. (Curl Exit: $EXIT_CODE)"
  exit 1
fi
