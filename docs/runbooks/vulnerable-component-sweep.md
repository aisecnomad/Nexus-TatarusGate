# Vulnerable component sweep

> **Today:** the Registry's AgentBOM index, the one command that lists every
> backend with a named component version, and backend quarantine are not
> built ([Read this first](README.md#read-this-first)). The steps say what
> each part must achieve and how to do it by hand until then.

## Trigger

An advisory naming a component version

An advisory from a vendor, a distribution, a CVE feed or your own scanners
that names a component and its affected versions. Nothing watches advisories
for registered backends yet. The advisories for TatarusGate's own
dependencies are a different path: Verified CI checks them on every change
and weekly (`cargo deny`), and a fix ships as a release.

## Owner

Supply-chain security

Supply-chain security is not yet a role in the specification's roles table
(`OPS-Q5`).

## Target

Every affected backend listed and quarantined in 30 minutes

The clock starts when the advisory reaches supply-chain security.

## What stops while it runs

The quarantined backends

Every tool of a quarantined backend stops, for every tenant that uses it.
Backends that are not quarantined keep working.

## Steps

1. Record the advisory and the start.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Manual: write down the advisory's identifier, the component, its affected
   and fixed versions, and where the advisory came from.

2. Not yet available: listing every backend that contains the component
   version from the Registry's AgentBOM index (`tatarusctl inventory export`
   is planned, not built). Instead, take the list of registered backends from
   the Registry and, for each, check the component version against its
   software bill of materials or ask its owner. Write the affected backends,
   with the namespace and Deployment of each one you run, to
   `$EVIDENCE_DIR/affected-backends.txt`.

3. Not yet available: quarantining a backend in the Registry, which hides it
   until two people lift the quarantine. The controller's
   `QuarantineBackend` is library code. Instead, stop each affected backend
   at the platform, in a way that can be undone once it is patched. Do not
   kill the backend: a quarantine is lifted after the fix, and no command
   lifts a kill. For a backend you run in Kubernetes, keep its definition and
   scale it to zero:

   ```bash
   export BACKEND_NAMESPACE=billing             # one affected backend's namespace
   export BACKEND_DEPLOYMENT=billing-mcp        # and its Deployment
   kubectl get deployment "$BACKEND_DEPLOYMENT" --namespace "$BACKEND_NAMESPACE" --output yaml > "$EVIDENCE_DIR/$BACKEND_DEPLOYMENT.yaml"
   kubectl scale deployment "$BACKEND_DEPLOYMENT" --namespace "$BACKEND_NAMESPACE" --replicas=0
   ```

   Manual: for a backend you do not run, such as a SaaS service, remove its
   routes through your deployment's route configuration, with a second
   approver. Record each backend and the time it stopped.

4. Manual: tell each backend's owner and the tenants that use it what stopped
   and why, and what fixed version lets it return.

5. Manual: once a backend runs a fixed version, two people agree to restore
   it (scale it back up or restore its routes), and record both names.

## Exit check

Every backend in `affected-backends.txt` is stopped, within 30 minutes of the
advisory. For each one you run in Kubernetes:

```bash
kubectl get deployment "$BACKEND_DEPLOYMENT" --namespace "$BACKEND_NAMESPACE" --output jsonpath='{.status.replicas}'   # empty or 0
```

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Listed and stopped after | Target met | Record |
|---|---|---|---|---|---|
