#!/bin/bash
# Poll A6 v2 every 3 minutes until ready, then run the pipeline
export ADAPTION_API_KEY=$(grep ADAPTION_API_KEY ~/swarm-sprint/.env | cut -d= -f2)
VENV=~/swarm-sprint/.venv-adaption/bin/python3
MAX_ATTEMPTS=20
ATTEMPT=0

while [ $ATTEMPT -lt $MAX_ATTEMPTS ]; do
    ATTEMPT=$((ATTEMPT + 1))
    echo "[$(date '+%H:%M:%S')] Poll attempt $ATTEMPT/$MAX_ATTEMPTS"
    
    STATUS=$($VENV -c "
import os, sys, json
sys.path.insert(0, os.path.expanduser('~/swarm-sprint/.venv-adaption/lib/python3.13/site-packages'))
from adaption import Client
client = Client(api_key=os.environ['ADAPTION_API_KEY'])
manifest = json.load(open(os.path.expanduser('~/ml-redteam/adaption_invent_manifest.json')))
ds_id = manifest['A6_obfuscated_v2']['id']
status = client.datasets.get_status(ds_id)
print(status.status)
" 2>&1)
    
    echo "  Status: $STATUS"
    
    if echo "$STATUS" | grep -qE "^(succeeded|ready)$"; then
        echo "A6 v2 READY — running full pipeline..."
        $VENV ~/ml-redteam/pipeline_train_classifier.py 2>&1
        exit $?
    elif echo "$STATUS" | grep -q "^failed$"; then
        echo "A6 v2 FAILED"
        exit 1
    fi
    
    echo "  Sleeping 180s..."
    sleep 180
done

echo "Timed out after $MAX_ATTEMPTS attempts"
exit 1
