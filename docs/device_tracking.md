# Device Tracking Module

The Device Tracking module in Primers Security provides comprehensive tools for tracking and monitoring devices across multiple data sources. This document covers the features, usage, and configuration of the device tracking functionality.

## Features

- **Multi-source Tracking**: Combine data from carrier APIs, law enforcement databases, and local network scanning
- **Offline Capabilities**: Scan and track devices on local networks without internet access
- **Risk Assessment**: Automatic risk scoring based on multiple threat indicators
- **Flexible Identification**: Support for various device identifiers (IMEI, IMSI, MAC, IP, hostname)
- **Asynchronous Operation**: Non-blocking operations for better performance
- **Extensible Architecture**: Easy to add new data sources and tracking methods

## Installation

1. Ensure all dependencies are installed:
   ```bash
   pip install -r requirements.txt
   ```

2. Copy the example configuration file:
   ```bash
   mkdir -p ~/.primers
   cp config.example.yaml ~/.primers/config.yaml
   ```

3. Update the configuration file with your API keys and settings.

## Usage

### Basic Commands

#### Track a Device
```bash
# Track by IMEI
primers device track 123456789012345 --type imei

# Track by MAC address
primers device track 00:11:22:33:44:55 --type mac

# Track by IP address
primers device track 192.168.1.100 --type ip
```

#### Scan Local Network
```bash
# Basic network scan
primers device scan

# Specify network interface
primers device scan --interface eth0

# Save results to file
primers device scan --output scan_results.json --format json
```

### Advanced Usage

#### Filtering and Output Control
```bash
# Disable location tracking
primers device track 123456789012345 --no-location

# Output in JSON format
primers device track 123456789012345 --format json > device_info.json

# Increase verbosity
primers -v device track 123456789012345
```

## Configuration

The device tracking module can be configured using the main configuration file (`~/.primers/config.yaml`). Key configuration sections include:

### Carrier API
- `enabled`: Enable/disable carrier lookups
- `api_key`: Your carrier API key
- `api_secret`: Your carrier API secret
- `endpoint`: API endpoint URL
- `rate_limit`: Maximum requests per minute

### Law Enforcement API
- `enabled`: Enable/disable law enforcement database lookups
- `api_key`: Your LEO API key
- `endpoint`: API endpoint URL
- `agency_id`: Your agency identifier

### Offline Tracking
- `scan_interval`: Seconds between network scans
- `max_offline_duration`: Seconds before marking a device as offline
- `port_scanning`: Port scanning configuration
  - `enabled`: Enable/disable port scanning
  - `common_ports`: List of ports to scan
  - `timeout`: Connection timeout in seconds

## Data Sources

The device tracker integrates with multiple data sources:

1. **Carrier APIs**: For device information and cellular location
2. **Law Enforcement Databases**: For stolen devices and warrants
3. **Local Network Scanning**: For devices on the same network
4. **Public Databases**: For device and vendor information

## Risk Assessment

Each device is assigned a risk score based on:
- Known security vulnerabilities
- Suspicious activity patterns
- Law enforcement records
- Anomalous network behavior

## Troubleshooting

### Common Issues

1. **Permission Denied**
   - Ensure the application has proper permissions to access network interfaces
   - On Linux, you may need to run with `sudo` for certain operations

2. **API Connection Issues**
   - Verify your API keys and endpoint URLs
   - Check your internet connection
   - Review rate limits and quotas

3. **No Devices Found**
   - Verify the network interface is correct
   - Check if the target device is powered on and connected
   - Try using a different identifier type

## Security Considerations

- **Data Privacy**: Be aware of privacy laws when tracking devices
- **API Keys**: Keep your API keys secure and never commit them to version control
- **Network Access**: Only scan networks you have permission to monitor
- **Legal Compliance**: Ensure compliance with all applicable laws and regulations

## License

This module is part of the Primers Security tool and is licensed under the [MIT License](LICENSE).
