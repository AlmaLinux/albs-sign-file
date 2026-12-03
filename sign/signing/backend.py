import logging
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Tuple

from fastapi import UploadFile

from sign.config import settings
from sign.rpm.rpm_sign import RpmSignOutcome


class SigningBackend(ABC):
    # Backend type, as set in settings.signing_backend; reported to callers
    # in the X-Sign-Backend response header.
    name: str = ''

    @abstractmethod
    def key_exists(self, keyid: str) -> bool:
        pass

    def resolve_keyid(self, keyid: str) -> Optional[str]:
        """
        Resolve a requested key to the ID this backend knows it by.

        Returns None if the key does not exist. Backends that accept
        several spellings of one key return the canonical one, so key
        grants and logs refer to a single ID.
        """
        return keyid if self.key_exists(keyid) else None

    def key_names(self, keyid: str) -> List[str]:
        """
        Every ID the resolved ``keyid`` is known by, canonical one first.

        A grant on any of them entitles a caller to the key.
        """
        return [keyid]

    @abstractmethod
    def list_keys(self) -> List[str]:
        pass

    @abstractmethod
    async def sign(
        self,
        keyid: str,
        file: UploadFile,
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> str:
        pass

    @abstractmethod
    async def sign_batch(
        self,
        keyid: str,
        files: List[UploadFile],
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> List[Tuple[str, str]]:
        pass

    def supports_rpm_signing(self) -> bool:
        """
        Whether this backend can sign RPM headers.

        ``rpmsign`` asks a gpg-compatible program for the signature: gpg
        itself on the GPG backend, the KMS signer on the KMS backend.
        """
        return False

    async def sign_rpm(
        self,
        keyid: str,
        file: UploadFile,
        user_email: str = '',
    ) -> RpmSignOutcome:
        raise NotImplementedError(
            'RPM header signing is not supported by this backend'
        )


_backend_instance: Optional[SigningBackend] = None


def _fetch_external_passphrases() -> Optional[Dict[str, str]]:
    """Fetch GPG passphrases from the configured secret store, if any."""
    if not settings.bitwarden_enabled:
        return None
    from sign.pgp.bitwarden import fetch_passphrases

    return fetch_passphrases(
        keyids=settings.pgp_keys,
        username=settings.bitwarden_username,
        password=settings.bitwarden_password,
        password_file=settings.bitwarden_password_file,
        collection_id=settings.bitwarden_collection_id,
    )


def collect_gpg_passphrases() -> Dict[str, str]:
    """
    Collect and verify the passphrases of every configured GPG key.

    Runs in the launcher process before the web workers start. Sources are
    the same as a worker would use on its own: the secret store, then
    development mode, then an interactive prompt on the terminal, so an
    operator types each passphrase once however many workers there are.

    Raises
    ------
    sign.pgp.errors.ConfigurationError
        If a key is missing from the keyring or a passphrase is wrong.
    """
    import gnupg

    from sign.pgp.pgp_password_db import PGPPasswordDB

    pass_db = PGPPasswordDB(
        gnupg.GPG(gpgbinary=settings.gpg_binary, keyring=settings.keyring),
        settings.pgp_keys,
        development_mode=settings.pass_db_dev_mode,
        development_password=settings.pass_db_dev_pass,
        preloaded_passwords=_fetch_external_passphrases(),
    )
    pass_db.ask_for_passwords()
    return pass_db.get_passwords()


def get_signing_backend() -> SigningBackend:
    global _backend_instance

    if _backend_instance is not None:
        return _backend_instance

    backend_type = settings.signing_backend

    if backend_type == 'gpg':
        from sign.pgp import PGP
        from sign.pgp.passphrase_handoff import take_passphrases

        # Passphrases handed over by the launcher (start.py) were already
        # collected and verified there; use them as they are, so a worker
        # never prompts and never restarts the shared gpg-agent.
        preloaded_passwords = take_passphrases()
        verify_preloaded = preloaded_passwords is None
        if preloaded_passwords is None:
            preloaded_passwords = _fetch_external_passphrases()

        _backend_instance = GPGAdapter(
            PGP(
                keyring=settings.keyring,
                gpg_binary=settings.gpg_binary,
                pgp_keys=settings.pgp_keys,
                pass_db_dev_mode=settings.pass_db_dev_mode,
                pass_db_dev_pass=settings.pass_db_dev_pass,
                max_upload_bytes=settings.max_upload_bytes,
                tmp_dir=settings.tmp_dir,
                preloaded_passwords=preloaded_passwords,
                verify_preloaded_passwords=verify_preloaded,
            )
        )
        logging.info("Using GPG signing backend")

    elif backend_type == 'kms':
        kms_key_ids = settings.get_kms_key_ids()
        kms_gpg_fingerprints = settings.get_kms_gpg_fingerprints()

        if not kms_key_ids:
            raise ValueError(
                "KMS backend requires SF_KMS_CONFIG_FILE with keys"
            )
        if not kms_gpg_fingerprints:
            raise ValueError(
                "KMS config missing gpg_fingerprint for keys"
            )

        from sign.kms import KMS

        _backend_instance = KMSAdapter(
            KMS(
                key_ids=kms_key_ids,
                gpg_fingerprints=kms_gpg_fingerprints,
                access_key_id=settings.kms_access_key_id,
                secret_access_key=settings.kms_secret_access_key,
                region=settings.kms_region,
                signing_algorithm=settings.kms_signing_algorithm,
                max_upload_bytes=settings.max_upload_bytes,
                tmp_dir=settings.tmp_dir,
                max_workers=settings.kms_max_workers,
                rpm_signer_binary=settings.kms_rpm_signer_binary,
                rpm_upload_limit=settings.rpm_upload_limit,
                rpm_sign_max_concurrency=settings.rpm_sign_max_concurrency,
                rpm_sign_timeout=settings.rpm_sign_timeout,
                rpmsign_binary=settings.rpmsign_binary,
                rpm_binary=settings.rpm_binary,
            )
        )
        logging.info("Using AWS KMS signing backend")

    else:
        raise ValueError(f"Unknown signing backend: {backend_type}")

    return _backend_instance


class GPGAdapter(SigningBackend):
    name = 'gpg'

    def __init__(self, pgp):
        self._pgp = pgp

    def key_exists(self, keyid: str) -> bool:
        return self._pgp.key_exists(keyid)

    def list_keys(self) -> List[str]:
        return [key['keyid'] for key in self._pgp.list_keys()]

    async def sign(
        self,
        keyid: str,
        file: UploadFile,
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> str:
        if raw_signature:
            raise ValueError(
                "raw_signature is not supported with GPG backend"
            )
        return await self._pgp.sign(
            keyid=keyid,
            file=file,
            detach_sign=detach_sign,
            digest_algo=digest_algo,
        )

    async def sign_batch(
        self,
        keyid: str,
        files: List[UploadFile],
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> List[Tuple[str, str]]:
        if raw_signature:
            raise ValueError(
                "raw_signature is not supported with GPG backend"
            )
        return await self._pgp.sign_batch(
            keyid=keyid,
            files=files,
            detach_sign=detach_sign,
            digest_algo=digest_algo,
        )

    def supports_rpm_signing(self) -> bool:
        return True

    async def sign_rpm(
        self,
        keyid: str,
        file: UploadFile,
        user_email: str = '',
    ) -> RpmSignOutcome:
        return await self._pgp.sign_rpm(
            keyid=keyid,
            file=file,
            user_email=user_email,
        )


class KMSAdapter(SigningBackend):
    """
    Adapter for AWS KMS signing backend.

    Produces PGP-compatible signatures using AWS KMS for the
    cryptographic operations.
    """

    name = 'kms'

    def __init__(self, kms):
        self._kms = kms

    def key_exists(self, keyid: str) -> bool:
        return self._kms.key_exists(keyid)

    def resolve_keyid(self, keyid: str) -> Optional[str]:
        return self._kms.resolve_keyid(keyid)

    def key_names(self, keyid: str) -> List[str]:
        return self._kms.key_names(keyid)

    def list_keys(self) -> List[str]:
        return self._kms.list_keys()

    async def sign(
        self,
        keyid: str,
        file: UploadFile,
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> str:
        return await self._kms.sign(
            keyid=keyid,
            file=file,
            detach_sign=detach_sign,
            digest_algo=digest_algo,
            raw_signature=raw_signature,
        )

    async def sign_batch(
        self,
        keyid: str,
        files: List[UploadFile],
        detach_sign: bool = True,
        digest_algo: str = 'SHA256',
        raw_signature: bool = False,
    ) -> List[Tuple[str, str]]:
        return await self._kms.sign_batch(
            keyid=keyid,
            files=files,
            detach_sign=detach_sign,
            digest_algo=digest_algo,
            raw_signature=raw_signature,
        )

    def supports_rpm_signing(self) -> bool:
        return self._kms.supports_rpm_signing()

    async def sign_rpm(
        self,
        keyid: str,
        file: UploadFile,
        user_email: str = '',
    ) -> RpmSignOutcome:
        return await self._kms.sign_rpm(
            keyid=keyid,
            file=file,
            user_email=user_email,
        )
