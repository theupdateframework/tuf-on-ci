import logging
import os
import platform
import sys
import tempfile
from collections.abc import Callable
from configparser import ConfigParser
from urllib import parse

import click
from platformdirs import user_data_dir
from securesystemslib.signer import (
    HSMSigner,
    Key,
    Signer,
    SigstoreSigner,
    TKeySigner,
)

logger = logging.getLogger(__name__)

# Mapping from YubiKey PIV slot name to PKCS#11 CKA_ID used by libykcs11.
# Includes the standard Digital Signature slot (9c) and retired slots (82-95);
# excludes 9a (auth), 9d (key management), and 9e (PIN policy NEVER by default).
PIV_SLOTS: dict[str, int] = {
    "9c": 2,
    **{f"{slot:02x}": i for i, slot in enumerate(range(0x82, 0x96), start=5)},
}
PIV_SLOT_FOR_KEYID: dict[int, str] = {v: k for k, v in PIV_SLOTS.items()}


class HardwareKeyNotFoundError(Exception):
    """Raised when the expected hardware signing key is not currently connected."""


def parse_hsm_uri(uri: str) -> tuple[int, str | None]:
    """Return (hsm_keyid, token_label) parsed from an hsm: URI."""
    parsed = parse.urlparse(uri)
    if parsed.scheme != HSMSigner.SCHEME:
        raise ValueError(f"Not an HSM URI: {uri}")
    keyid = int(parsed.path) if parsed.path else HSMSigner.SCHEME_KEYID
    label = dict(parse.parse_qsl(parsed.query)).get("label")
    return keyid, label


def format_hsm_key(
    token_label: str | None, hsm_keyid: int, scheme: str | None = None
) -> str:
    """Format a human-readable description for an HSM token and slot."""
    slot = PIV_SLOT_FOR_KEYID.get(hsm_keyid)
    slot_str = f"slot {slot}" if slot is not None else f"keyid {hsm_keyid}"
    base = f"{token_label}, {slot_str}" if token_label else f"HSM ({slot_str})"
    if scheme:
        return f"{base} ({scheme})"
    return base


def describe_signer(signer: Signer, key: Key | None = None) -> str:
    """Return a human-readable description of a signer/device."""
    if isinstance(signer, HSMSigner):
        return format_hsm_key(signer.token_label, signer.hsm_keyid)
    if isinstance(signer, TKeySigner):
        return "Tillitis TKey"
    if isinstance(signer, SigstoreSigner):
        return "Sigstore"
    if key is not None:
        return f"{key.keytype} key"
    return type(signer).__name__


# some known locations where we might find libykcs11.
# These should all be _system_ locations (not user writable)
LIBYKCS11_LOCATIONS = {
    "Linux": [
        "/usr/lib/x86_64-linux-gnu/libykcs11.so",
        "/usr/lib64/libykcs11.so",
        "/usr/local/lib/libykcs11.so",
    ],
    "Darwin": ["/opt/homebrew/lib/libykcs11.dylib", "/usr/local/lib/libykcs11.dylib"],
}


def bold(text: str) -> str:
    return click.style(text, bold=True)


class User:
    """Class that manages user configuration and manages the users signer cache"""

    def __init__(self, config_path: str, data_path: str | None = None):
        self._config_path = config_path

        self._config = ConfigParser(interpolation=None)
        self._config.read(config_path)

        # TODO: create config if missing, ask/confirm values from user
        if not self._config:
            raise click.ClickException(f"Settings file {config_path} not found")
        try:
            self.name = self._config["settings"]["user-name"].lower()
            if not self.name.startswith("@"):
                self.name = f"@{self.name}"
            self.push_remote = self._config["settings"]["push-remote"]
            self.pull_remote = self._config["settings"]["pull-remote"]
        except KeyError as e:
            raise click.ClickException(
                f"Failed to find required setting {e} in {config_path}"
            ) from e

        # User cache/state for signing keys
        if data_path is None:
            data_dir = user_data_dir("tuf-on-ci-sign")
            self._app_data_path = os.path.join(data_dir, "signing-keys.ini")
        else:
            self._app_data_path = data_path

        self._app_data = ConfigParser(interpolation=None)
        if os.path.exists(self._app_data_path):
            self._app_data.read(self._app_data_path)
        if "signing-keys" not in self._app_data:
            self._app_data["signing-keys"] = {}

        # probe for pykcs11lib if it's not set
        try:
            self.pykcs11lib = self._config["settings"]["pykcs11lib"]
        except KeyError:
            for loc in LIBYKCS11_LOCATIONS.get(platform.system(), []):
                if os.path.exists(loc):
                    self.pykcs11lib = loc
                    logger.debug("Using probed YKCS11 location %s", self.pykcs11lib)
                    break
            else:
                raise click.ClickException("Failed to find libykcs11")

        # signer cache gets populated as they are used the first time
        self._signers: dict[str, Signer] = {}

    @staticmethod
    def _make_secrets_handler(
        slot_hint: str | None = None,
    ) -> Callable[[str], str]:
        def get_secret(secret: str) -> str:
            if slot_hint and secret.startswith("pin"):
                msg = (
                    f"Enter {secret} ({slot_hint}) to sign "
                    "(provide touch/bio authentication if needed)"
                )
            else:
                msg = (
                    f"Enter {secret} to sign "
                    "(provide touch/bio authentication if needed)"
                )

            # special case for tests -- prompt() will lockup trying to hide STDIN:
            if not sys.stdin.isatty():
                return sys.stdin.readline().rstrip()
            return click.prompt(bold(msg), hide_input=True)

        return get_secret

    @staticmethod
    def _hsm_slot_hint(uri: str) -> str | None:
        if not uri.startswith(f"{HSMSigner.SCHEME}:"):
            return None
        hsm_keyid, _ = parse_hsm_uri(uri)
        slot = PIV_SLOT_FOR_KEYID.get(hsm_keyid)
        return f"slot {slot}" if slot is not None else f"keyid {hsm_keyid}"

    def get_signer(self, key: Key, key_desc: str | None = None) -> Signer:
        """Returns a Signer for the given public key

        The signer sources are (in order):
        * signers cached via set_signer()
        * any configured signer from local config file 'signing-keys' section
        * any configured signer from User cache 'signing-keys' section
        * remaining keys without config:
          * ml-dsa keys, we assume TKey and attempt re-config
          * sigstore keys, a Signer is automatically created
          * any remaining keys, connected HSM tokens are searched for a matching key
        """
        if key.keyid in self._signers:
            return self._signers[key.keyid]

        from_cache = False
        uri: str | None = None
        if "signing-keys" in self._config and key.keyid in self._config["signing-keys"]:
            # Local repository configuration override
            uri = self._config["signing-keys"][key.keyid]
        elif key.keyid in self._app_data["signing-keys"]:
            # User cache/state
            uri = self._app_data["signing-keys"][key.keyid]
            from_cache = True

        if uri is not None:
            if uri.startswith(f"{HSMSigner.SCHEME}:"):
                _, token_label = parse_hsm_uri(uri)
                if token_label is None:
                    uri = self._resolve_unlabeled_hsm_uri(
                        key, uri, from_cache=from_cache, key_desc=key_desc
                    )
            return Signer.from_priv_key_uri(
                uri, key, self._make_secrets_handler(self._hsm_slot_hint(uri))
            )

        # No config found: try to generate it and store in state
        if key.keytype == "ml-dsa":
            desc = key_desc or f"key {key.keyid}"
            click.echo(
                f"No TKey configuration found for {desc}. Attempting to "
                "recreate configuration..."
            )
            click.prompt(
                bold("Please insert your Tillitis TKey and press enter"),
                default=True,
                show_default=False,
            )
            passphrase: str | None = click.prompt(
                bold("Enter TKey passphrase (press Enter for none)"),
                hide_input=True,
                default="",
                show_default=False,
            )
            if passphrase == "":
                passphrase = None
            try:
                uri, imported_key = TKeySigner.import_(passphrase=passphrase)
            except Exception as e:
                raise click.ClickException(f"Failed to read TKey: {e}") from e

            if imported_key.keyval != key.keyval:
                raise RuntimeError(
                    "TKey configuration failed, public key does not match: "
                    "This can mean incorrect passphrase or the need to configure "
                    "an older TKey device binary hash."
                )
            click.prompt(
                bold(
                    "Please unplug and re-insert your Tillitis TKey, then press enter"
                ),
                default=True,
                show_default=False,
            )
        elif key.keytype == "sigstore-oidc":
            uri = "sigstore:?ambient=false"
        else:
            uri = self._recover_hsm_uri(key, key_desc=key_desc)

        signer = Signer.from_priv_key_uri(
            uri, key, self._make_secrets_handler(self._hsm_slot_hint(uri))
        )
        self.save_signing_key_uri(key.keyid, uri)
        return signer

    def _resolve_unlabeled_hsm_uri(
        self,
        key: Key,
        uri: str,
        *,
        from_cache: bool,
        key_desc: str | None = None,
    ) -> str:
        """Resolve an unlabeled hsm: URI against connected tokens."""
        desc = key_desc or f"key {key.keyid[:8]}"
        try:
            discovered = HSMSigner.import_all()
        except Exception as e:
            raise click.ClickException(f"Failed to read HW key: {e}") from e

        if not discovered:
            # Connected token(s) expose no unauthenticated public keys
            # (e.g. CKA_PRIVATE=True): fall back to the configured URI.
            return uri

        for matched_uri, imported_key in discovered:
            if imported_key.keyval == key.keyval:
                if from_cache and matched_uri != uri:
                    logger.debug(
                        "Upgrading cached HSM URI for %s to %s", key.keyid, matched_uri
                    )
                    self.save_signing_key_uri(key.keyid, matched_uri)
                return matched_uri

        tokens = list(
            dict.fromkeys(
                label
                for disc_uri, _ in discovered
                if (label := parse_hsm_uri(disc_uri)[1])
            )
        )
        found_str = f" ({', '.join(tokens)})" if tokens else ""
        raise HardwareKeyNotFoundError(
            f"No matching HSM key found for {desc} on connected token(s){found_str}. "
            "Please insert the YubiKey holding this key."
        )

    def _recover_hsm_uri(self, key: Key, key_desc: str | None = None) -> str:
        """Search connected HSM tokens to recover the URI for an unconfigured key."""
        desc = key_desc or f"key {key.keyid[:8]}"
        click.echo(
            f"No HSM configuration found for {desc} ({key.scheme}). "
            "Searching connected tokens..."
        )
        try:
            discovered = HSMSigner.import_all()
        except Exception as e:
            raise click.ClickException(f"Failed to read HW key: {e}") from e

        for uri, imported_key in discovered:
            if imported_key.keyval == key.keyval:
                hsm_keyid, token_label = parse_hsm_uri(uri)
                click.echo(
                    f"Found matching key on {format_hsm_key(token_label, hsm_keyid)}"
                )
                return uri

        tokens = list(
            dict.fromkeys(
                label
                for disc_uri, _ in discovered
                if (label := parse_hsm_uri(disc_uri)[1])
            )
        )
        found_str = f" ({', '.join(tokens)})" if tokens else ""
        raise HardwareKeyNotFoundError(
            f"No matching HSM key found for {desc} on connected token(s){found_str}. "
            "Check that the right YubiKey is inserted, or configure the key URI "
            f"under [signing-keys] in {self._config_path}."
        )

    def set_signer(self, key: Key, signer: Signer) -> None:
        """Cache a signer for a keyid

        This should be called after a successful signing operation
        """
        self._signers[key.keyid] = signer

    def save_signing_key_uri(self, keyid: str, uri: str) -> None:
        """Save a signing key URI in user cache."""
        self._app_data["signing-keys"][keyid] = uri

        state_dir = os.path.dirname(os.path.abspath(self._app_data_path))
        os.makedirs(state_dir, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=state_dir, delete=False) as temp_file:
            temp_path = temp_file.name
            self._app_data.write(temp_file)
            temp_file.flush()
            if os.path.exists(self._app_data_path):
                mode = os.stat(self._app_data_path).st_mode
                os.chmod(temp_path, mode)
        os.replace(temp_path, self._app_data_path)
