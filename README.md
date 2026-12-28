<div align="center">

# Platform

Bootstrap, isolation and recovery for a privately operated Kubernetes cluster.

**[Architecture](#architecture)** · [Workloads](#workloads) · [Security model](#security-model) · [Recovery](#platform-responsibilities)

</div>

The cluster runs trusted workloads for a single owner. Its public configuration
lets readers examine the boundaries without access to the running system.

## Architecture

Three projects share responsibility for a running service. The application
publishes a signed image and Helm chart. [Application composition](https://github.com/snaraj/platform-k8s-infra)
selects a verified pair. This repository sets the permissions under which
Flux can reconcile that selection.

```mermaid
flowchart TD
    A[Application release] -->|Signed image and chart| B[Verified selection]
    B -->|Desired state| C[Flux]
    P[Platform] -->|Reconciliation permissions| C
    P -->|Isolation and resource limits| N[Application namespace]
    C -->|Apply within those limits| N
```

## Platform responsibilities

- **Bootstrap** pins the components needed to reproduce the host and cluster.
- **Isolation** gives each workload its own namespace, service account and
  resource limits. Application changes operate within those boundaries.
- **Recovery** starts from reviewed configuration and verified artifacts.
  Replicas on the same host share its failure modes. Recovering application
  data also requires the workload's own backup and restore procedure.

## Workloads

The [composition validator](https://github.com/snaraj/platform-k8s-infra/blob/main/scripts/validate.py)
defines which applications may participate. The
[acquisition receipt](https://github.com/snaraj/platform-k8s-infra/blob/main/docs/assurance/195-chart-acquisition-receipt.json)
identifies the selected releases. The [application manifests](https://github.com/snaraj/platform-k8s-infra/tree/main/kubernetes/websites)
include naranjo.online, lidersea.com, obsync and hospedajedonlolo.com.
Consult the current selections before drawing conclusions about a build.

| Evidence | What it establishes |
| --- | --- |
| Verified chart selection | A specific application release is declared |
| Suspended release or placeholder digest | The selection cannot establish readiness |
| Current reconciliation and workload checks | Whether the declared revision reached a healthy workload |

A namespace or a release in Git alone says nothing about current traffic.

## Security model

Public application traffic uses outbound tunnels, separate from private
administration. Flux reads public Git without write credentials. Policy limits workload
access and rejects unsupported exposure. Private inventory and operational
credentials stay outside the repository. Adding untrusted tenants would
require a new security assessment.

[Threat model](docs/security/threat-model.md) ·
[Control matrix](docs/security/security-control-matrix.md) · [Decisions](docs/adr/)

## Delivery and change control

Each [platform source release](docs/runbooks/platform-source-releases.md)
binds the source revision and its change notes to a signed record.
Application reconciliation follows the configured Git source independently.
Changing that source requires [convergence and rollback checks](docs/runbooks/application-source-transition.md).

## Repository layout

[Bootstrap](bootstrap/) and [Kubernetes configuration](kubernetes/) describe
the system. [Policies](policies/) and [tests](tests/) define which changes
it accepts. [Runbooks](docs/runbooks/) cover operation and recovery.

## Development and review

Start with the [local development guide](docs/runbooks/local-macos-development.md)
and [review requirements](AGENTS.md). Run `make check-fast` with Python and
Git or `make check` with the [pinned tools](versions.env). These checks
validate the repository. Live enforcement requires separate evidence.
