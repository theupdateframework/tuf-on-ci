# Copyright 2023 Google LLC

"""tuf-on-ci-sign: A command line signing tool for TUF-on-CI signing events"""

import logging
import os

import click

from tuf_on_ci_sign._common import (
    application_update_reminder,
    get_signing_key_input,
    git_expect,
    push_changes,
    signing_event,
)
from tuf_on_ci_sign._signer_repository import SignerState
from tuf_on_ci_sign._user import User

logger = logging.getLogger(__name__)


@click.command()  # type: ignore[arg-type]
@click.version_option()
@click.option("-v", "--verbose", count=True, default=0)
@click.option("--push/--no-push", default=True)
@click.argument("event-name", metavar="signing-event")
def sign(verbose: int, push: bool, event_name: str):
    """Signing tool for TUF-on-CI signing events."""
    logging.basicConfig(level=logging.WARNING - verbose * 10)

    application_update_reminder()

    toplevel = git_expect(["rev-parse", "--show-toplevel"])
    settings_path = os.path.join(toplevel, ".tuf-on-ci-sign.ini")
    user_config = User(settings_path)

    with signing_event(event_name, user_config) as repo:
        if repo.state == SignerState.UNINITIALIZED:
            click.echo("No metadata repository found")
            change_status = None
        elif repo.state == SignerState.INVITED:
            click.echo(
                f"You have been invited to become a signer for role(s) {repo.invites}."
            )
            rotated_keys = {
                rolename: prev_keys
                for rolename in repo.invites
                if (prev_keys := repo.get_user_keys(rolename, known_good=True))
            }
            key, uri = get_signing_key_input(rotated_keys=rotated_keys or None)
            for rolename in repo.invites.copy():
                # Modify the delegation
                role_config = repo.get_role_config(rolename)
                assert role_config
                repo.set_role_config(rolename, role_config, key)
            user_config.save_signing_key_uri(key.keyid, uri)

            # Sign everything
            if repo.unsigned:
                roles = repo.ordered_unsigned
                click.echo(f"Your signature is requested for role(s) {roles}.")
                for rolename in roles:
                    click.echo(repo.status(rolename))
                    repo.sign(rolename)
            change_status = f"{user_config.name} accepted invitation"
        elif repo.state == SignerState.SIGNATURE_NEEDED:
            roles = repo.ordered_unsigned
            click.echo(f"Your signature is requested for role(s) {roles}.")
            for rolename in roles:
                click.echo(repo.status(rolename))
                repo.sign(rolename)
            change_status = f"Signature from {user_config.name}"
        elif repo.state == SignerState.NO_ACTION:
            change_status = None
        else:
            raise NotImplementedError

        if repo.state != SignerState.UNINITIALIZED:
            for rolename, invitees in repo.waiting_for_invites().items():
                click.echo(
                    f"Role {rolename} cannot be signed yet: waiting for open "
                    f"invitation(s) ({', '.join(invitees)})."
                )

        if change_status:
            git_expect(["add", "metadata"])
            git_expect(["commit", "-m", change_status, "--signoff"])
            if push:
                push_changes(user_config, event_name, change_status)
            else:
                # TODO: maybe deal with existing branch?
                click.echo(f"Creating local branch {event_name}")
                git_expect(["branch", event_name])
        else:
            click.echo("Nothing to do.")
