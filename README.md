# Primers Security

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python: 3.8+](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

Advanced OSINT and Security Analysis Tool for security professionals and researchers.

## Features

- **Phone Number Analysis**: Lookup carrier, location, and risk assessment
- **Device Tracking**: Track devices by IMEI, MEID, or serial number
- **Modular Design**: Easily extensible with new modules and integrations
- **Secure**: Implements security best practices and audit logging
- **Cross-Platform**: Works on Linux, macOS, and WSL

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- Git (for development)

### Install from Source

1. Clone the repository:
   ```bash
   git clone https://github.com/primers/primers-security.git
   cd primers-security
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Install in development mode:
   ```bash
   pip install -e .
   ```

### Install from DEB Package

1. Download the latest `.deb` package from the [releases page](https://github.com/primers/primers-security/releases)

2. Install using `dpkg`:
   ```bash
   sudo dpkg -i primers-security_1.0.0_amd64.deb
   sudo apt-get install -f  # Install any missing dependencies
   ```

## Usage

### Basic Commands

```bash
# Show help
primers --help

# Show version
primers version

# Lookup phone number information
primers phone lookup +1234567890 --carrier --location --risk

# Track a device by IMEI
primers device track 123456789012345 --type imei

# View configuration
primers config show

# Set configuration value
primers config set general.log_level DEBUG
```

### Configuration

Primers Security looks for configuration in the following locations (in order of precedence):

1. Command line arguments
2. Environment variables (prefixed with `PRIMERS_`)
3. Configuration file at `/etc/primers-security/config.yaml`
4. Default configuration

Example configuration file (`/etc/primers-security/config.yaml`):

```yaml
general:
  log_level: INFO
  log_file: /var/log/primers-security/primers.log
  config_dir: /etc/primers-security
  data_dir: /var/lib/primers-security

modules:
  phone_lookup:
    enabled: true
    providers:
      - numverify
      - twilio_lookup
      - abstractapi
  
  device_tracker:
    enabled: true
    providers:
      - carrier
      - offline_networks

api_keys:
  numverify: your_api_key_here
  twilio_sid: your_sid_here
  twilio_token: your_token_here
```

## Development

### Setting Up Development Environment

1. Clone the repository:
   ```bash
   git clone https://github.com/primers/primers-security.git
   cd primers-security
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. Install development dependencies:
   ```bash
   pip install -r requirements-dev.txt
   ```

4. Install in development mode:
   ```bash
   pip install -e .
   ```

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=primers tests/

# Run specific test file
pytest tests/test_phone_lookup.py
```

### Building the DEB Package

```bash
# Install build dependencies
sudo apt-get install build-essential debhelper devscripts fakeroot

# Build the package
dpkg-buildpackage -b -us -uc

# The .deb package will be created in the parent directory
```

## Security

Primers Security follows security best practices, including:

- Secure file permissions
- Audit logging of sensitive operations
- Input validation and sanitization
- Secure credential storage
- Regular security updates

### Reporting Security Issues

Please report security issues to `security@primers.xyz`. We take security seriously and will respond promptly.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) for details on how to submit pull requests.

## Support

For support, please open an issue on GitHub or contact us at `support@primers.xyz`.
