# Docker updates: pull, then recreate

A newer image of a container is an update like the others (APT, Winget, PowerShell): the Updates tab lists it, *Install all*
and the update alert take it, and every source has its own *Install all*. It takes two steps, and the second one is
what makes it a real update.

1. **Pull** (`pullContainerImage`, agents 1.47.0+). `docker pull` of the image of the container. The container still runs the
   old image: the row shows *Pulled, recreate pending* and stays an update.
2. **Recreate** (`recreateContainer`, agents 1.48.0+). The agent recreates **that one container** on the pulled image, the way
   Watchtower does it. The other containers of a stack are not touched (no `docker compose` command: a stack is not
   recreated as a whole).

**One button, *Install*.** The row of a container has no separate *Recreate*: *Install* sends the pull and, when the agent reports it
`succeeded`, the server sends the recreation of every container that runs the image (`Device::recreateAfterPull`, called by
`DeviceCommandController::result`). When the image is pulled already (the last pull `succeeded`, the container still runs the old
one: the recreation failed or was not sent), *Install* sends only the recreation (`Device::containerInstallCall`). *Install all* and
the alert do the same per container.

**A pull is used up** once the container was recreated on it (a recreation of that container and image that `succeeded` after the
pull, `Device::pullCommandOf($image, $container)`): a newer image of the same tag then needs a new pull. **A recreation the chain missed**
(refused while another command of the container was active, a restart of the server between the two) is sent by the next report
(`Device::recreatePending`, from `ProcessDeviceReport`) unless the last recreation of the container failed since the pull: the
row shows why (*Recreate failed*), *Install* tries again. The recreated container keeps the network aliases (the name of a compose
service; agents 1.52.3+).

## Sensitive containers

The lock next to a container in the Docker tab marks it as sensitive (the setting `docker.sensitive.<name>` of the device,
`Device::isContainerSensitive`). The portal never updates it: it is not in *Install all*, the update alert or its count,
it has no *Install* button, a recreation is refused and not sent after a pull. An image shared with a container that is not
sensitive is still pulled, only that other one is recreated. A command queued before the mark still runs.

## The name of the image (agents 1.52.1+)

`docker ps` shows the **ID** of the image instead of its name once the tag points to another image (right after the pull), so the
agent reads the name a container was created from with `docker inspect` (`Get-DockerContainerRefs`: `Config.Image`) for the report,
the update check and the checks of both commands. Before 1.52.1 the recreation was refused with "$container does not run $image on
this device" after every pull. A container whose image ID differs from the one its tag has now reports `ImageUpdate` true, so the row
stays an update until it is recreated.

## Queue (agents 1.52.2+)

Docker tasks are in the **one queue of all updates** ([actions/updates.md](actions/updates.md)): they run one at a time, in the order they arrive,
together with the OS, application and module updates (`Add-DockerQueue` puts them into `$script:UpdateQueue`, `Start-NextUpdate`
starts them). *Install all* sends one pull per image; the later ones, and the ones that come while APT or Winget installs, show
*Queued* (the agent says "Waiting for the updates that are being installed" / "Waiting for the Docker task before: ...") and start when the one before ends.
Before 1.52.2 Docker had a queue of its own and ran beside the update job; before 1.52.0 a second task failed with "Already pulling ...".
A recreate whose image is no longer on the device (pruned since the pull) pulls it again before the container is touched.

## How the agent recreates one container

Only with `docker_actions` on in the approved config (the same rule as the pull).

1. `docker inspect` of the container. A container that uses something the create below does not carry over is **refused**
   and keeps running: a host network (`host`, `none`, `container:`), a host PID, IPC, UTS or user namespace, GPU device requests,
   volumes from another container, links.
2. The settings of the container become the arguments of `docker create` on the new image: name, hostname, environment,
   labels, restart policy, the first network, ports, bind mounts and tmpfs, devices, DNS, extra hosts, capabilities, security
   options, privileged, read-only root, memory and CPU limits, log driver and options, user, working directory, tty,
   stdin, stop signal, healthcheck, entrypoint and command. Like Watchtower (`GetCreateConfig`, agents 1.53.2+), only what
   `docker run` changed is passed: `docker image inspect` of the image the container runs (`Invoke-DockerRecreate`, `-ImageConfig`
   of `Get-DockerCreateArgs`) gives its defaults, and an environment variable, user, working directory, entrypoint or command
   equal to them is not passed. The new image brings its own defaults; a changed entrypoint takes the whole command with it.
   Before 1.53.2 every setting was copied, so a new image with another entrypoint or command ran the old one's defaults.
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
