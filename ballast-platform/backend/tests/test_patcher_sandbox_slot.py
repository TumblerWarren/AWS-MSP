"""The single coding-sandbox slot recovers from a container left behind by a stopped platform task."""
from __future__ import annotations

from unittest.mock import MagicMock

import docker

from app.agents import patcher_sandbox as ps


def _connection(container):
    connection = MagicMock()
    if container is None:
        connection.containers.get.side_effect = docker.errors.NotFound("gone")
    else:
        connection.containers.get.return_value = container
    return connection


def test_orphan_slot_with_the_sandbox_label_is_removed():
    container = MagicMock(labels={ps.IMAGE_LABEL: "1"})
    assert ps._remove_orphan_slot(_connection(container)) is True
    container.remove.assert_called_once_with(force=True)


def test_slot_name_without_the_sandbox_label_is_never_removed():
    container = MagicMock(labels={"something": "else"})
    assert ps._remove_orphan_slot(_connection(container)) is False
    container.remove.assert_not_called()


def test_missing_slot_container_counts_as_free():
    assert ps._remove_orphan_slot(_connection(None)) is True
