- **Grafana runs from an image without a shell or Alpine packages (#1465).** The `monitoring`
  profile uses the `distroless` variant of the same Grafana 13.4.1. The admin password still
  comes from `.secrets/grafana_admin_password`; data and dashboard are kept. If you override
  `GF_..__FILE` variables in your own Compose file, write `$$__file{path}` there instead: this
  image ignores the first form without an error.
- **`setup.sh --https` checks the nginx configuration with the proxy's image again (#1465).** Since that
  image changed, the check was skipped on a machine without nginx.
