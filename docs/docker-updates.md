# Docker updates: pull, then recreate

A newer image of a container is an update like the others (APT, Winget, PowerShell): the Updates tab lists it, *Install all*
and the update alert take it, and every source has its own *Install all*. It takes two steps, and the second one is
what makes it a real update.

1. **Pull** (`pullContainerImage`, agents 1.47.0+). `docker pull` of the image of the container. The container still runs the
   old image: the row shows *Pulled, recreate pending* and stays an update.
2. **Recreate** (`recreateContainer`, agents 1.48.0+). The agent recreates **that one container** on the pulled image, the way
   Watchtower does it. The other containers of a stack are not touched (no `docker compose` command: a stack is not
   recreated as a whole).

## Queue (agents 1.52.0+)

Docker tasks run **one at a time** on the agent, in the order they arrive (`Add-DockerQueue`, `Start-NextDockerTask`): *Install all*
sends one pull per image, the later ones show *Waiting for the Docker task before: ...* and start when the one before ends.
Before 1.52.0 a second task failed with "Already pulling ...". A recreate whose image is no longer on the device (pruned since the
pull) pulls it again before the container is touched.

## How the agent recreates one container

Only with `docker_actions` on in the approved config (the same rule as the pull).

1. `docker inspect` of the container. A container that uses something the create below does not carry over is **refused**
   and keeps running: a host network (`host`, `none`, `container:`), a host PID, IPC, UTS or user namespace, GPU device requests,
   volumes from another container, links.
2. The settings of the container become the arguments of `docker create` on the new image: name, hostname, environment,
   labels, restart policy, the first network, ports, bind mounts and tmpfs, devices, DNS, extra hosts, capabilities, security
   options, privileged, read-only root, memory and CPU limits, log driver and options, user, working directory, tty,
   stdin, stop signal, healthcheck, entrypoint and command.
3. The container is stopped and renamed to `<name>.mdm-old`. The new one is created with the settings of step 2 and the other
   networks of the container are connected to it, then it is started (if it was running).
4. The new container must run the new image (its image ID is the one of the pull). Then the old one is removed. Named
   volumes are not touched: they are not removed with a container.
5. **Any failure puts the old container back** under its name and started again if it was running; the command is `failed`
   with the reason. A container that is not running afterwards is a failure too.

The server does not send the recreation for an image that is not pulled yet (*Pull the newer image first*), nor for a
container that does not run that image on the device.

## What is not carried over

Refused, not recreated with a different setting: the network modes above, GPU requests, host namespaces, links and volumes from
another container. A static IP of a container on a user network is not kept either (the network is connected without it):
such a container is refused in a later version if it turns out to matter.

## Checks

- `tests/Unit/AgentDockerRecreateTest.php` runs the argument builder and the refusals with pwsh against a sample `docker inspect`.
  The docker commands themselves are not run by the tests.
- `DockerUpdatesTest` covers the server side: the rules of the command, the states of the rows, Install all and the alert.
