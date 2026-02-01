#!/usr/bin/env python3
from setuptools import setup, find_packages
import os

# Read the README.md for the long description
with open('README.md', 'r', encoding='utf-8') as f:
    long_description = f.read()

# Read requirements
with open('requirements.txt') as f:
    requirements = f.read().splitlines()

setup(
    name="primers-security",
    version="1.0.0",
    description="Primers Security - Advanced OSINT and Security Analysis Tool",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="Primers Security Team",
    author_email="security@primers.xyz",
    url="https://github.com/primers/primers-security",
    packages=find_packages(where='src'),
    package_dir={'': 'src'},
    install_requires=requirements,
    entry_points={
        'console_scripts': [
            'primers=primers.cli:main',
        ],
    },
    python_requires='>=3.8',
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Information Technology',
        'Intended Audience :: System Administrators',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Topic :: Security',
        'Topic :: System :: Systems Administration',
    ],
    data_files=[
        ('/etc/primers-security', ['config/config.yaml']),
        ('/etc/systemd/system', ['debian/primers-security.service']),
    ],
    include_package_data=True,
    zip_safe=False,
)
