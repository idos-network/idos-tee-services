#!/bin/bash
set -ueo pipefail

cd /home/deploy/

# Script dir for sourcing shared scripts
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Configure minimal networking to reach S3
source "$SCRIPT_DIR/shared/basic.ash"
configure_basic_networking "$S3_SECRETS_BUCKET"

# Get vsock.json for enclave networking
aws s3 cp "s3://$S3_SECRETS_BUCKET/facesign/vsock.json" ./vsock.json --region "$S3_SECRETS_REGION"
source "$SCRIPT_DIR/shared/vsock.ash"
setup_vsock_networking "./vsock.json"

# Get config.env and source it
aws s3 cp "s3://$S3_SECRETS_BUCKET/facesign/config.env" ./config.env --region "$S3_SECRETS_REGION"

# Load env vars from config.env to global space
set -a
source ./config.env
set +a

if false; then #SSH#
  source "$SCRIPT_DIR/shared/ssh.ash"
  setup_ssh "${SSH_PUBLIC_KEY:-}"
fi

# Add mongo host to /etc/hosts
# TODO: Solve this in configuration
echo "127.0.0.1 $(echo "$MONGO_HOST" | sed 's#-cluster.cluster-#-cluster.#')" | tee -a /etc/hosts

# NBD
source "$SCRIPT_DIR/shared/nbd.ash"
setup_nbd "facesign"

echo "Fetching Caddyfile from S3"
CADDYFILE=Caddyfile
aws s3 cp "s3://$S3_SECRETS_BUCKET/facesign/$CADDYFILE" "./$CADDYFILE" --region "$S3_SECRETS_REGION"
if [ ! -f "./$CADDYFILE" ]; then
  echo "Couldn't download $CADDYFILE from S3, exiting"
  exit 1
fi

echo "Ensure folder exists for caddy"
mkdir -p /mnt/encrypted/caddy
mkdir -p  /mnt/encrypted/caddy/acme/acme-staging-v02.api.letsencrypt.org-directory/users/deployers@fractal.id/

# So that the FaceTec .so file can load some stuff on /tmp.
mount /tmp -o remount,exec

# Setup mongo uri in env.ts and facetec config.yaml
sed -i "s#uri: INSERT YOUR MONGO URL HERE#uri: \"${MONGO_URI//&/\\&}\"#" $HOME_FACETEC_CUSTOM_SERVER/deploy/config.yaml
sed -i "s#export const MONGO_URI = \"INSERT YOUR MONGO URL HERE\";#export const MONGO_URI = \"${MONGO_URI//&/\\&}\";#" $HOME_FACESIGN_SERVICE/env.ts
sed -i "s#export const HOST = \"INSERT YOUR HOST HERE\";#export const HOST = \"${HOST//&/\\&}\";#" $HOME_FACESIGN_SERVICE/env.ts
sed -i "s#export const RELAY_JWT_PUBLIC_KEY_BASE_64 = \"INSERT YOUR RELAY JWT PUBLIC KEY HERE\";#export const RELAY_JWT_PUBLIC_KEY_BASE_64 = \"${RELAY_JWT_PUBLIC_KEY_BASE_64//&/\\&}\";#" $HOME_FACESIGN_SERVICE/env.ts

echo "Fetching FaceTec SDK server core jar from S3"
aws s3 sync "s3://$FACETEC_SDK_BUCKET/FaceTec-Server-Webservice/FaceTecSDK-Server-Core-$FACETEC_SDK_VERSION/libs/" /home/FaceTec_Server_Core/libs  --region "$FACETEC_SDK_REGION"
aws s3 sync s3://$FACETEC_SDK_BUCKET/FaceTec-Server-Webservice/FaceTec-Server-Webservice-$FACETEC_SDK_VERSION/URCTemplates /home/URCTemplates
aws s3 sync s3://$FACETEC_SDK_BUCKET/FaceTec-Server-Webservice/FaceTec-Server-Webservice-$FACETEC_SDK_VERSION/OCRTemplates /home/OCRTemplates

# Generate-once secrets (shared/aws.ash), decrypted with attestation into /run/secrets
generate_once facesign facetec_private_key.pem "$AWS_KMS_SECRETS_FACETEC_KEY_ID" "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | base64 | tr -d '\\n'" facetec_public_key.pem

# Master key of the stored images' encryption (Mongo FLE, `local` provider): 96 random bytes.
# Only express and java get it, read when they start.
generate_once facesign fle_master_key "$AWS_KMS_FLE_ARN" "openssl rand -base64 96 | tr -d '\\n'"

# Public facetec sdk key is stored unencrypted in the bucket
aws s3 cp "s3://$S3_SECRETS_BUCKET/facesign/facetec_public_key.pem" "$HOME_FACESIGN_SERVICE/facetec_public_key.pem" --region "$S3_SECRETS_REGION"

# Replace facetec encryption private key in facetec service
# An assignment of its own, so that a failed decode stops the boot
FACETEC_PRIVATE_KEY=$(base64 -d < /run/secrets/facetec_private_key.pem | tr -d '\n')
sed -i "s|^faceMapEncryptionKey:.*|faceMapEncryptionKey: \"$FACETEC_PRIVATE_KEY\"|" $HOME_FACETEC_CUSTOM_SERVER/deploy/config.yaml

# Ensure there are 3d-db and logs directories
echo "Creating /mnt/encrypted/facetec directories..."
mkdir -p \
    /mnt/encrypted/facetec/search-3d-3d-database \
    /mnt/encrypted/facetec/search-3d-3d-database-export \
    /mnt/encrypted/facetec/search-3d-3d-accessibility \
    /mnt/encrypted/facetec/search-3d-2d-face-portrait \
    /mnt/encrypted/facetec/search-3d-2d-kiosk \
    /mnt/encrypted/facetec/search-2d-2d-id-scan \
    /mnt/encrypted/facetec/search-2d-2d-profile-pic \
    /mnt/encrypted/facetec/search-2d-2d-face-portrait \
    /mnt/encrypted/logs

# Set-up facesign service
echo "Fetching key 1 public multibase from S3"
KEY_1_MULTIBASE_PUBLIC_FILE=multibase_key_1_public.txt
aws s3 cp "s3://$S3_SECRETS_BUCKET/$KEY_1_MULTIBASE_PUBLIC_FILE" "$HOME_FACESIGN_SERVICE/$KEY_1_MULTIBASE_PUBLIC_FILE" --region "$S3_SECRETS_REGION"
if [ ! -f "$HOME_FACESIGN_SERVICE/$KEY_1_MULTIBASE_PUBLIC_FILE" ]; then
  echo "Couldn't download $KEY_1_MULTIBASE_PUBLIC_FILE from S3, exiting"
  exit 1
fi

# The JWT key is shared between entropy and facesign services (so not in /facesign s3)
generate_once "" jwt_token_private.pem "$AWS_KMS_JWT_KEY_ID" "openssl ecparam -name secp521r1 -genkey -noout | base64 | tr -d '\\n'" jwt_token_public.pem
base64 -d < /run/secrets/jwt_token_private.pem > "$HOME_FACESIGN_SERVICE/jwt_token_private.pem"

mkdir -p /mnt/encrypted/vector

source "$SCRIPT_DIR/shared/s6.ash"
source "$SCRIPT_DIR/shared/clock.ash"
setup_clock_sync

export HOME=/home/deploy
# node directly, not `npm start`: s6-supervise signals its direct child, and an
# npm wrapper would leak the node process on restart and keep holding the port.
s6_service express 'cd "$HOME_FACESIGN_SERVICE" && export NODE_ENV=production FLE_MASTER_KEY="$(cat /run/secrets/fle_master_key)" && exec node index.ts'
s6_service uls     'cd "$HOME_FACETEC_USAGE_LOGS" && exec node index.js start'
# Java's AWS SDK (MONGODB-AWS auth) reads IMDS via the metadata proxy from shared/basic.ash
s6_service java    'cd "$HOME_FACETEC_CUSTOM_SERVER/deploy" && export AWS_EC2_METADATA_SERVICE_ENDPOINT=http://127.0.0.2 FLE_MASTER_KEY="$(cat /run/secrets/fle_master_key)" && sleep 5 && exec bash run.ash'
s6_service caddy   'cd /home/deploy && exec caddy run --config /home/deploy/Caddyfile --adapter caddyfile'
s6_service node    'exec node_exporter --no-collector.kernel_hung'
s6_service vector  'exec vector --config /etc/vector/vector.yaml'
s6_service_once uls

echo "Running services under s6"
exec s6-svscan /etc/s6
