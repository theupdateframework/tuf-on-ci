import logging
import os
import platform
import sys
import tempfile
from configparser import ConfigParser

import click
from keylet import TKeyNotInFirmwareModeError, TKeyUnexpectedAppError
from platformdirs import user_data_dir
from securesystemslib.signer import HSMSigner, Key, Signer, TKeySigner

logger = logging.getLogger(__name__)

# Mapping from YubiKey PIV slot name to PKCS#11 CKA_ID used by libykcs11.
# Includes the standard Digital Signature slot (9c) and retired slots (82-95);
# excludes 9a (auth), 9d (key management), and 9e (PIN policy NEVER by default).
PIV_SLOTS: dict[str, int] = {
    "9c": 2,
    **{f"{slot:02x}": i for i, slot in enumerate(range(0x82, 0x96), start=5)},
}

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

    def get_signer(self, key: Key) -> Signer:
        """Returns a Signer for the given public key

        The signer sources are (in order):
        * signers cached via set_signer()
        * any configured signer from local config file 'signing-keys' section
        * any configured signer from User cache 'signing-keys' section
        * remaining keys without config:
          * ml-dsa keys, we assume TKey and attempt re-config
          * sigstore keys, a Signer is automatically created
          * any remaining keys, HSM PIV slots are probed for a matching public key
        """

        def get_secret(secret: str) -> str:
            msg = f"Enter {secret} to sign (provide touch/bio authentication if needed)"

            # special case for tests -- prompt() will lockup trying to hide STDIN:
            if not sys.stdin.isatty():
                return sys.stdin.readline().rstrip()
            return click.prompt(bold(msg), hide_input=True)

        if key.keyid in self._signers:
            return self._signers[key.keyid]
        if "signing-keys" in self._config and key.keyid in self._config["signing-keys"]:
            # Local repository configuration override
            uri = self._config["signing-keys"][key.keyid]
            return Signer.from_priv_key_uri(uri, key, get_secret)
        if key.keyid in self._app_data["signing-keys"]:
            # User cache/state
            uri = self._app_data["signing-keys"][key.keyid]
            return Signer.from_priv_key_uri(uri, key, get_secret)

        # No config found: try to generate it and store in state
        if key.keytype == "ml-dsa":
            click.echo(
                f"No TKey configuration found for key {key.keyid}. Attempting to "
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
            except (TKeyUnexpectedAppError, TKeyNotInFirmwareModeError) as e:
                raise click.ClickException(
                    f"Failed to read TKey: {e}. "
                    "Please unplug and re-insert your TKey to reset it, then try again."
                ) from e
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
            uri = self._recover_hsm_uri(key)

        signer = Signer.from_priv_key_uri(uri, key, get_secret)
        self.save_signing_key_uri(key.keyid, uri)
        return signer

    def _recover_hsm_uri(self, key: Key) -> str:
        """Probe HSM PIV slots to recover the URI for an unconfigured key."""
        click.echo(
            f"No HSM configuration found for key {key.keyid} ({key.scheme}). "
            "Attempting to recreate configuration..."
        )
        click.prompt(
            bold("Please insert your Yubikey and press enter"),
            default=True,
            show_default=False,
        )

        for slot, hsm_keyid in PIV_SLOTS.items():
            try:
                uri, imported_key = HSMSigner.import_(hsm_keyid=hsm_keyid)
            except ValueError as e:
                msg = str(e)
                if (
                    "No PKCS#11 token found" in msg
                    or "Multiple PKCS#11 tokens found" in msg
                    or "PYKCS11LIB" in msg
                ):
                    raise click.ClickException(f"Failed to read HW key: {e}") from e
                logger.debug("PIV slot %s (keyid %d): %s", slot, hsm_keyid, e)
                continue
            except Exception as e:
                raise click.ClickException(f"Failed to read HW key: {e}") from e

            if imported_key.keyval == key.keyval:
                logger.debug("Matched key %s in PIV slot %s", key.keyid, slot)
                return uri

        raise click.ClickException(
            f"No matching HSM key found for {key.keyid} in PIV slots "
            "(9c or 82-95). Check that the right Yubikey is inserted, "
            "or configure the key URI under [signing-keys] in "
            f"{self._config_path}."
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
