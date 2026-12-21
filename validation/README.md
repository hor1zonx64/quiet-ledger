# validation/

Planned helpers:

- `check_alerts` — snapshot Elastic alert state before/after a stage and report
  new runtime detections (file-scan alerts on written binaries are tracked
  separately).
- `cleanup` — stop the host process, remove temporary payload files and restore
  lab state.
