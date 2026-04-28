from setuptools import setup, find_packages

setup(
    name="secure-dfs",
    version="1.0.0",
    description="Secure Distributed File Storage with End-to-End Encryption",
    author="Secure DFS",
    python_requires=">=3.11",
    packages=find_packages(),
    install_requires=[
        "cryptography>=41.0.0",
        "reedsolo>=1.7.0",
        "flask>=3.0.0",
        "flask-cors>=4.0.0",
        "requests>=2.31.0",
        "click>=8.1.7",
        "rich>=13.7.0",
        "pyyaml>=6.0.1",
        "python-dotenv>=1.0.0",
    ],
    entry_points={
        "console_scripts": [
            "dfs=cli.local_cli:cli",
        ],
    },
)
