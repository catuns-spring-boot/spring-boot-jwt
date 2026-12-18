#!/usr/bin/env bash
# Guards the POMs that get published. Run after `mvn package` (flatten runs in process-resources).
# Adapted from spring-boot-base; each check here is a regression that has already shipped once.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() { echo "::error::$1"; exit 1; }

poms=(jwt-*/.flattened-pom.xml)
[ -f "${poms[0]}" ] || fail "no jwt-*/.flattened-pom.xml: flatten did not run"

# Maven Central rejects POMs without this metadata.
for f in "${poms[@]}"; do
  for e in description url licenses developers scm; do
    grep -q "<$e>" "$f" || fail "$f has no <$e>, which Maven Central requires"
  done
done

# No unresolved property in anything we publish: ${revision} or ${project.version} in a BOM
# would resolve against the consumer's project.
for f in .flattened-pom.xml "${poms[@]}"; do
  grep -q '\${' "$f" && fail "$f still contains an unresolved \$(grep -o '\${[^}]*}' "$f" | head -1)"
done

# Annotation processors belong in maven-compiler-plugin annotationProcessorPaths, never in
# consumers' dependencies. The library does not use Lombok (removed in 2.0).
for f in "${poms[@]}"; do
  grep -qE '<artifactId>spring-boot-(configuration|autoconfigure)-processor</artifactId>' "$f" \
    && fail "$f declares an annotation processor as a dependency"
  grep -q '<artifactId>lombok</artifactId>' "$f" \
    && fail "$f declares Lombok: the library does not use it"
done

# Library jars must not ship application config (it would override the consuming app's).
for m in jwt-*/; do
  ls "$m"src/main/resources/application*.{yml,yaml,properties} >/dev/null 2>&1 \
    && fail "$m ships an application config file"
done

echo "Published POMs OK"
