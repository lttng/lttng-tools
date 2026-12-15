# Security policy

## Reporting

Security reports may be submitted via email to `security@lttng.org` with [all
information](https://lttng.org/community/#bug-reporting-guidelines) as
required by any other bug report.

## Supported versions

Information and policies regarding which versions are supported can
be found on the [project website](https://lttng.org/community/#supported-releases).

## Security model and assumptions

As a general guiding principle, LTTng is to be used in a trusted environment.
It is not specifically designed to be resiliant against malicious actors.

### Network communications

The relay daemon (`lttng-relayd`) and the trace streaming and live reading
functionalities must only be used on trusted networks with trusted peers.
The corresponding protocols provide neither authentication nor encryption.

Clients connecting to the session daemon's TCP agent registration interface
are assumed to be trusted.

### Tracing group

Members of the tracing group (`tracing` by default) must be considered to
have privileges equivalent to those of the root user.

Access controls between members of the tracing group are provided for
convenience and do not constitute a security boundary.

### Unprivileged users and applications

Access to the root session daemon's control interface is restricted to root
and members of the tracing group.

Applications can read and modify the contents of the ring buffers to which
they have access. They can therefore compromise the confidentiality,
integrity, and availability of trace data in those ring buffers, including
data produced by other applications sharing them (see `lttng-concepts(7)`'s
section on buffer ownership).

### Trace data

Trace data may contain sensitive information. LTTng does not guarantee the
authenticity, integrity, or completeness of recorded traces and is not
intended to provide tamper-proof audit logs.

### Crash buffers

Crash buffers to be recovered by `lttng-crash` are assumed to be trusted.
While `lttng-crash` attemps to be resilient to corrupted and certain
classes of tampered data scenarios, the origin of crash buffer files is
assumed to be trusted.
