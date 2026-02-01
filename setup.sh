#!/bin/bash
set -e

# Install required packages
sudo apt-get update
sudo apt-get install -y build-essential debhelper devscripts fakeroot

# Create package structure
mkdir -p package/DEBIAN
mkdir -p package/usr/local/bin
mkdir -p package/usr/local/lib/primers
mkdir -p package/etc/primers
mkdir -p package/var/log/primers

# Copy files to package directory
cp debian/DEBIAN/* package/DEBIAN/
cp primers package/usr/local/bin/
cp requirements.txt package/usr/local/lib/primers/

# Copy the main package code
cp -r hidenomore package/usr/local/lib/primers/

# Set permissions
chmod 755 package/DEBIAN/postinst
chmod 755 package/DEBIAN/prerm
chmod 755 package/usr/local/bin/primers

# Build the package
dpkg-deb --build package primers-security_1.0.0_amd64.deb

# Clean up
rm -rf package

echo "\nPackage built: primers-security_1.0.0_amd64.deb"
echo "Install with: sudo dpkg -i primers-security_1.0.0_amd64.deb"
