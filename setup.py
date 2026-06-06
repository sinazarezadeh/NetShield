from setuptools import setup, find_packages

setup(
    name="netshield",
    version="0.1.0",
    description="AI-powered Intrusion Detection & Prevention System",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "scapy>=2.5.0",
        "tensorflow>=2.13.0",
        "redis>=5.0.0",
        "numpy>=1.24.0",
        "scikit-learn>=1.3.0",
        "pyyaml>=6.0",
        "click>=8.1.0",
        "psutil>=5.9.0",
    ],
    entry_points={
        "console_scripts": [
            "netshield=main:cli",
        ],
    },
)
