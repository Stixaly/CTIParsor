- **A drop folder can create reports (#693).** `python -m api.inbox`, or `compose.inbox.yaml` with Docker, imports the
  files deposited in a directory. It is off by default. A service stopped at any point neither loses a file nor
  creates a report twice.
