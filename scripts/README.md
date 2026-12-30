# AES secret rotation

`rotate-aes-secret.mjs` rotates supported encrypted database fields to a new `aes_secret`.
It does not change the deployment secret. It does not update the Helm chart.

## Rotation order

1. Choose a new secret. Keep the current secret for the rotation and for old backups.
2. Stop OpenFlow and all other database writers. Create a backup and test its restore.
3. Run the script with the old and new secrets. Wait for `Rotation committed`.
4. Update `aes_secret` in the deployment configuration to the new secret.
5. Restart OpenFlow with the new secret. Verify the application and its encrypted data.

Do not start OpenFlow with the new secret before the database rotation.
Do not start it with the old secret after the rotation.
Keep all writers stopped if the result is unknown. Use the recovery instructions below.

## Docker Compose

Run the script in a separate container that can reach MongoDB. Stop the API and other writers first.
Provide the four settings in a protected environment file. Do not put secret values in command arguments.
Run the preflight and apply steps below. Only then change `aes_secret` in the Compose configuration.
Recreate the API container with the new setting. Then verify the application.

For example, the script can run from the OpenFlow image:

```sh
docker run --rm --network NETWORK --env-file /protected/rotation.env \
  IMAGE /app/scripts/rotate-aes-secret.mjs --dry-run
```

Replace `NETWORK` and `IMAGE` with the deployment's network and image.
The environment file must set `MONGODB_URL`, `MONGODB_DB`, `OLD_AES_SECRET`, and `NEW_AES_SECRET`.
Protect that file and retain the old secret for backup recovery.

## Helm

Stop the OpenFlow replicas and all other database writers. Prevent controllers from restarting them during the rotation.
Run the same script in a temporary container or Job that can reach MongoDB. The chart does not create that Job.
Supply both secrets and the MongoDB settings through a protected environment. Run the preflight and apply steps below.

Only after `Rotation committed`, update `openflow.aes_secret` in the release's authoritative values source.
Run `helm upgrade` and restart the replicas with the new value. Verify the application before restoring other writers.
The current chart renders the value into the Deployment. Protect the values source, release history, and rendered manifests.
A later upgrade or an external controller must not restore the old secret.

## Limits

The script checks and rotates reconstructable history snapshots and deltas.
It stops for gaps, missing baselines, changing encryption markers, or other history it cannot validate.
It stops for serialized history updates in a `_hist` collection.
It also stops for legacy AES-CBC ciphertext, plaintext in a marked field, or an unsupported encrypted field location.
It stops if a database config document contains `aes_secret`.
These checks can block rotation even when the affected history does not contain encrypted fields.
The script does not support a database that cannot use multi-document transactions.
The transaction can fail if the database is too large for the server's transaction limits.
A dry run does not prove that the write transaction will succeed.

The script only processes fields marked by `_encrypt` in supported locations.
It cannot identify secrets stored outside those fields.
It does not rotate copies of the old key, backups, logs, or external credentials.

## Preparation

1. Stop every OpenFlow instance and every other database writer.
2. Take a consistent backup. Test a restore. Keep the old secret for that backup.
3. Confirm the MongoDB target and database name. Use a replica set or another transaction-capable topology.
4. Provide `MONGODB_URL`, `MONGODB_DB`, `OLD_AES_SECRET`, and `NEW_AES_SECRET` through a protected environment.
5. Run the dry run while all writers remain stopped:

   ```sh
   node scripts/rotate-aes-secret.mjs --dry-run
   ```

Do not pass secrets as command-line arguments. Do not put them in logs or shell history.
The script uses the first 32 JavaScript characters of each secret, as OpenFlow does.
Those characters must encode to exactly 32 UTF-8 bytes. The two effective keys must differ.

## Apply

Only continue if the dry run passes and the backup restore works.
Replace `DATABASE_NAME` with the exact value of `MONGODB_DB`:

```sh
node scripts/rotate-aes-secret.mjs --apply --confirm-db DATABASE_NAME --confirm-offline-and-backup
```

The final flag records the operator's confirmation. The script cannot verify that writers are stopped or the backup works.
The script rechecks the database and applies the changes in one transaction.
It uses majority write concern. It does not print secrets or ciphertext.

Keep writers stopped after the command. Set the new `aes_secret` in the deployment and check database configuration precedence.
Start one instance in a controlled environment and verify representative encrypted data and history.
Then restart the remaining instances with the same new secret.
The change invalidates existing internal JWTs. Users and clients might need new tokens.

If the transaction reports an error, the commit outcome can be unknown.
Keep all writers stopped. Determine the database state or restore the verified backup before retrying.
Do not change the deployment secret until the database state is known.

## Tests

Run the unit tests with `node --test scripts/rotate-aes-secret.test.mjs`.
The integration test requires a disposable MongoDB replica set in `TEST_MONGO_URI`.
Run it with `node --test scripts/rotate-aes-secret.integration.test.mjs`.
The integration test creates uniquely named databases on that server. Do not point it at production.

`rotate-aes-secret.restored.test.mjs` changes the database it tests. Use it only on a disposable, offline, network-isolated restored copy.
The script checks its arguments and replica-set name, but it cannot prove that the target is isolated.
It compares current documents and reconstructed history before and after rotation.
