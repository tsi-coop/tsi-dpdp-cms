# Quickstart

One script that gets the notice, records consent, checks it, withdraws, asks for erasure and confirms the purge.

The same calls, one at a time, are in the [System Integration Guide](../../../docs/guides/system-integration-guide.md#quickstart).

## Set up

1. DPO: publish the sample customer policy `examples/policy/website/website_customer_v1.json`.
2. Administrator: create an App and an API key with the `READ`, `WRITE` and `PURGE` scopes.
3. DPO: activate the App. Until then every call gets `403`.

## Run

```bash
API_KEY=<key> API_SECRET=<secret> FIDUCIARY_ID=<fiduciary id> POLICY_ID=<policy id> \
./quickstart.sh
```

It needs `curl` and `jq`. Set `BASE_URL` if the CMS is not at `http://localhost:8080`.

At step 6 the script waits. Open Compliance in the DPO console and run the check for the person it names.

Use a test installation. The records it creates are kept.
