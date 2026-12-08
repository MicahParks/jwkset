# jwkset.com

This is the open source project for the website https://jwkset.com. This website is a part of
the https://github.com/MicahParks/jwkset open source project.

The website is static. Its tools run in the browser as WebAssembly built from this module, so keys are generated and
read in the browser and never sent to a server.

# Self-host

Use the pre-built Docker container to self-host this website.

```
docker run --rm -p 8080:8080 micahparks/jwksetcom
```

You can then find the website hosted at http://localhost:8080

To build the site from source, run this in this directory. It writes the site to `dist`, which any static file server
can serve if it answers `/generate` and `/inspect` with `generate.html` and `inspect.html`.

```
go run ./cmd/build
go run ./cmd/server
```
