- **The images around CTIParsor lose most of their known vulnerabilities (#1465).**
  PostgreSQL 18.7, Grafana 13.4.1 and Node.js on Debian 13 replace older builds. The
  capture proxy moves to Squid 7.2 on an image without Perl, bash or a package
  manager, and the TLS proxy to the official nginx `slim` image. No setting, port,
  certificate path or volume changes: `docker compose pull && docker compose up -d`
  applies it, with a short restart of the database.
