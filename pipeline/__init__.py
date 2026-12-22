"""CTIParsor's pipeline: report in, STIX 2.1 bundle out."""

import os

#: CTIParsor's version (SemVer): the last release, ``0.0.0`` before the first.
#: ``scripts/release.py prepare`` sets it; a release tag ``vX.Y.Z`` must match
#: (docs/releasing.md).  Builds between two releases are told apart by git_rev.
__version__ = "1.1.0"

# transformers 5.27 installs `kernels` and lets a model it loads swap layers for
# compiled code downloaded from the Hugging Face Hub, unless this says no.  Set
# here because every entry point that loads a model imports `pipeline` first; a
# value the operator sets is kept.
os.environ.setdefault("USE_HUB_KERNELS", "NO")
