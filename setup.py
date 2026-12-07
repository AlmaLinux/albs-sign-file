from setuptools import find_packages, setup

setup(
    name='sign',
    version='0.1.0',
    # 'sign' alone matches only the top-level package, so an installed
    # sign-file-rpm-signer could not import sign.kms.
    packages=find_packages(include=['sign', 'sign.*']),
    install_requires=[
        'python-gnupg >= 0.5.6',
        'plumbum >= 1.10.0',
        'fastapi[all] >= 0.128.0',
        'aiofiles >= 22.1.0',
        'pexpect >= 4.8.0',
        'SQLAlchemy >= 1.4.42, < 3.0',
        'bcrypt >= 4.0.1',
        'pyjwt >= 2.4.0',
        'pydantic-settings >= 2.0.0',
        # 3.x drops sentry_sdk.scrubber, which sign.log builds the
        # credential-scrubbing EventScrubber from.
        'sentry-sdk >= 2.22.0, < 3',
        'psycopg2-binary >= 2.9.3',
        'alembic >= 1.13.1',
        'PyYAML >= 6.0',
    ],
    entry_points={
        'console_scripts': [
            'sign-file-rpm-signer = sign.kms.rpm_signer:main',
        ],
    },
    extras_require={
        'kms': [
            'boto3 >= 1.26.0',
            'PGPy13 >= 0.6.1rc1',
        ],
        'bitwarden': [
            'bitwarden-wrapper @ git+https://github.com/AlmaLinux/py-bitwarden-wrapper.git@0.1.17',
        ],
    },
)
