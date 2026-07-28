"""Docker lab lifecycle for isolated vulnerable targets on ``sec_lab_net``."""

from __future__ import annotations

import logging
import re
from typing import Any, Optional

import docker
from docker.errors import APIError, DockerException, ImageNotFound, NotFound

logger = logging.getLogger(__name__)

LAB_NETWORK_NAME = "sec_lab_net"
LAB_CONTAINER_LABEL = "genai-detection-engine.lab-target"
LAB_CONTAINER_LABEL_VALUE = "true"


class LabManagerError(Exception):
    """Base exception for lab management failures."""


class LabManager:
    """
    Manages vulnerable Docker targets on an isolated bridge network.

    Containers created by this manager are labeled for selective cleanup.
    """

    def __init__(self, network_name: str = LAB_NETWORK_NAME) -> None:
        self.network_name = network_name
        self._client: Optional[docker.DockerClient] = None
        self._managed_container_ids: list[str] = []

    @property
    def client(self) -> docker.DockerClient:
        """Lazy Docker client from the local environment."""
        if self._client is None:
            try:
                self._client = docker.from_env()
                self._client.ping()
            except DockerException as exc:
                raise LabManagerError(
                    "Docker daemon unavailable. Start Docker Desktop or the Docker service."
                ) from exc
        return self._client

    def _ensure_network(self) -> None:
        """Create the lab bridge network if it does not exist."""
        try:
            self.client.networks.get(self.network_name)
        except NotFound:
            logger.info("Creating bridge network %s", self.network_name)
            self.client.networks.create(
                self.network_name,
                driver="bridge",
                check_duplicate=True,
            )

    @staticmethod
    def _sanitize_name(image_name: str) -> str:
        slug = re.sub(r"[^a-zA-Z0-9]+", "-", image_name.split("/")[-1]).strip("-").lower()
        return f"lab-target-{slug}"[:63]

    def deploy_docker_target(
        self,
        image_name: str,
        port: int,
        *,
        host_port: Optional[int] = None,
        pull: bool = True,
    ) -> dict[str, Any]:
        """
        Pull (if needed) and run a vulnerable target on ``sec_lab_net``.

        Args:
            image_name: Docker image (e.g. ``vulnerables/web-dvwa``).
            port: Container port to expose (e.g. 80 for DVWA, 3000 for Juice Shop).
            host_port: Host binding; defaults to ``port`` for convenience.
            pull: Pull the image before run when missing locally.

        Returns:
            Dict with container id, name, image, host_port, and network.

        Raises:
            LabManagerError: On Docker or image errors.
        """
        if port < 1 or port > 65535:
            raise ValueError("port must be between 1 and 65535")

        bind_port = host_port if host_port is not None else port
        self._ensure_network()

        if pull:
            try:
                logger.info("Pulling image %s", image_name)
                self.client.images.pull(image_name)
            except APIError as exc:
                raise LabManagerError(f"Failed to pull {image_name}: {exc}") from exc

        try:
            self.client.images.get(image_name)
        except ImageNotFound as exc:
            raise LabManagerError(
                f"Image {image_name} not found locally and pull may have failed."
            ) from exc

        container_name = self._sanitize_name(image_name)
        labels = {LAB_CONTAINER_LABEL: LAB_CONTAINER_LABEL_VALUE}

        try:
            existing = self.client.containers.get(container_name)
            logger.warning("Removing existing container %s", container_name)
            existing.stop(timeout=10)
            existing.remove(force=True)
        except NotFound:
            pass
        except APIError as exc:
            raise LabManagerError(f"Could not replace container {container_name}: {exc}") from exc

        try:
            container = self.client.containers.run(
                image_name,
                name=container_name,
                detach=True,
                labels=labels,
                ports={f"{port}/tcp": bind_port},
                network=self.network_name,
                restart_policy={"Name": "no"},
            )
        except APIError as exc:
            raise LabManagerError(f"Failed to start {image_name}: {exc}") from exc

        self._managed_container_ids.append(container.id)
        info = {
            "container_id": container.id,
            "name": container_name,
            "image": image_name,
            "container_port": port,
            "host_port": bind_port,
            "network": self.network_name,
        }
        logger.info("Deployed lab target: %s", info)
        return info

    def cleanup_containers(self, *, remove_network: bool = False) -> list[str]:
        """
        Stop and remove lab target containers tracked by this manager and label.

        Args:
            remove_network: If True, remove ``sec_lab_net`` when no containers use it.

        Returns:
            List of removed container IDs.
        """
        removed: list[str] = []
        seen: set[str] = set()

        def _remove(container_id: str) -> None:
            if container_id in seen:
                return
            seen.add(container_id)
            try:
                container = self.client.containers.get(container_id)
                container.stop(timeout=15)
                container.remove(force=True)
                removed.append(container_id)
                logger.info("Removed container %s", container_id[:12])
            except NotFound:
                pass
            except APIError as exc:
                logger.warning("Failed to remove %s: %s", container_id[:12], exc)

        for cid in list(self._managed_container_ids):
            _remove(cid)
        self._managed_container_ids.clear()

        try:
            labeled = self.client.containers.list(
                all=True,
                filters={"label": f"{LAB_CONTAINER_LABEL}={LAB_CONTAINER_LABEL_VALUE}"},
            )
        except APIError as exc:
            raise LabManagerError(f"Failed to list lab containers: {exc}") from exc

        for container in labeled:
            _remove(container.id)

        if remove_network:
            try:
                network = self.client.networks.get(self.network_name)
                network.remove()
                logger.info("Removed network %s", self.network_name)
            except NotFound:
                pass
            except APIError as exc:
                logger.warning("Could not remove network %s: %s", self.network_name, exc)

        return removed
