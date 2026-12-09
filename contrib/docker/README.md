# Docker

## Run a cosigner or a registry

Each folder has a compose file that runs the daemon with its own PostgreSQL. Set
the environment variables in it first; the commented ones show their defaults.

```sh
just docker-up-cosignerd    # or just docker-up-registryd
```

or, in the daemon's folder:

```sh
docker compose up -d
```

The first start of a cosigner makes its identity key in the `data` volume. A
new volume is a new cosigner.

Both daemons speak plain HTTP on 127.0.0.1, cosignerd on port 3540 and registryd
on port 3541. Put a TLS proxy in front of them, see "Running a cosigner" in the
top-level README.

## Published images

A `v*` tag publishes both images to Docker Hub as `secondark/cosignerd` and
`secondark/registryd`, tagged with the version and `latest`.

## Build the images

The build needs the whole repository, so its context is the repository root:

```sh
just docker-build
```

or

```sh
docker build -f contrib/docker/cosignerd/Dockerfile -t snot-cosignerd .
docker build -f contrib/docker/registryd/Dockerfile -t snot-registryd .
```

Without compose:

```sh
docker run -d -v cosignerd:/var/lib/cosignerd -p 127.0.0.1:3540:3540 \
	-e COSIGNERD_DOMAIN=… -e COSIGNERD_COORDINATORS='["02…"]' snot-cosignerd
```
