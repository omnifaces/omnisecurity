# Build

```bash
mvn clean install
```

This by default skips Failsafe plugin (for integration tests).
It builds the Javadoc with all doclint checks, and fails on a warning: build with the Java of the deploy job, Java 21, because a newer Java checks more.
It runs the unit tests: `-DskipTests` does not skip them, `-DskipUTs` does.

# Run integration tests

Ensure that `it.sh` is executable:

```bash
chmod +x it.sh
```

Then run it:

```bash
./it.sh
```

It will pass-through all arguments to underlying `mvn clean verify`.
It runs on WildFly by default.
Pick another server profile with `-P`: `wildfly`, `glassfish`, `payara`, `liberty` or `tomee`.
GlassFish and Payara need Java 21.

```bash
./it.sh -P glassfish
```

The `liberty` profile runs `NoFacesIT` on a second Liberty server, which has no Faces, also when `-Dit.test` names other tests.

The `it.sh` script by default skips Surefire plugin (for unit tests) as well as Javadoc plugin.
