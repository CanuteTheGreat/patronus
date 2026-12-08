# ci/embedded-aarch64

Full router/AP firmware images are built once a day by `.forgejo/workflows/embedded-images-nightly.yml`, never per push; for a signed trial image of one sha dispatch that workflow on the branch (`only=ax1800-openrc`, a green run on the sha is the proof a rollout needs) or build per unit with the pack harness (`ci-docker.sh up|build|qemu|rollback <openrc|systemd>`, `units-run.sh <sha>`).
