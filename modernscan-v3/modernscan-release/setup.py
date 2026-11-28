from setuptools import setup

setup(
    name="modernscan",
    version="3.0.0",
    description="Audit keamanan web untuk developer: Burp/ZAP integration, code audit, CI/CD gate",
    author="Maulana Dwi Febrian Arajak",
    license="MIT",
    py_modules=["modernscan"],
    python_requires=">=3.9",
    entry_points={"console_scripts": ["modernscan=modernscan:main"]},
)
