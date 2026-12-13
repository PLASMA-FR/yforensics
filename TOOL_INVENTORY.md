# Development environment

Read-only inspection before implementation found Debian 13.7 on x86-64 Linux 6.18.64, Python 3.12.14 with SQLite 3.53.1, Node 24.22.3 and npm 11.19.1. The container reported five available processors with a four-core quota, 16 GiB memory limit and 30 GiB free disk.

| Component | Observed | Use |
| --- | --- | --- |
| libmagic / file | 5.46 | Supplemental MIME identification |
| libseccomp | .so.2 | Linux worker confinement |
| FFprobe / Poppler / readelf | 7.1.5 / 25.03 / 2.44 | Present, no shell adapters |
| tshark, fls, mmls, Volatility, ExifTool, YARA, 7z | Absent | No dependency on these executables |
| Python libraries | Project-local virtual environment | See pyproject.toml and the runtime tools command |
