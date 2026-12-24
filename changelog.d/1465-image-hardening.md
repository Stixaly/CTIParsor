- **Hardened container images: no package manager, Perl, pip or setuid program (#1465).**
  Both images drop the system tools CTIParsor never runs; the API image also loses the
  X server and the worker image its copy of Node.js. They are smaller, and nothing
  changes in how they are started. An image of yours built `FROM` one of them can no
  longer run `apt-get` or `pip install`: install what you need in CTIParsor's
  `Dockerfile` instead, above the hardening step.
