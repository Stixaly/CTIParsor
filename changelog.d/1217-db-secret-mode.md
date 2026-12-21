- **The database starts again after `setup.sh` on Linux: `.secrets/db_password` is back to 644 (#1217).** Since
  #1299, `setup.sh` and `make .secrets/db_password` wrote the file as 600. Compose bind-mounts it with the host
  file's mode, and postgres reads it as uid 70 (app and worker as uid 1001), so on a native-Linux Docker daemon
  postgres stopped at start with `/run/secrets/db_password: Permission denied`: a new install and the documented
  upgrade both ended with a database that never came up. The `.secrets` directory stays 700, which keeps other
  host accounts away from the file. If you ran `setup.sh` from `main` after #1299, run it again, or
  `chmod 644 .secrets/db_password`. Found by `scripts/check_clean_install.sh` on the 1.1.0 candidate.
