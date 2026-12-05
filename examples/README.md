This directory contains sample repositories used for testing Architect Drift Reviewer.

test_project:
- Circular Python dependency between routes and services

layered_python:
- Controller -> service -> repository architecture
- Direct database access from a controller
- Controller skipping the service layer

layered_java:
- Spring-style controller/service/repository/model layout with JPA in repositories

layered_go:
- Go module with internal/handler, internal/service and internal/repository packages

layered_ts:
- TypeScript controller/service/repository example with a layer skip

alt_naming:
- Same layered roles with handlers / use_cases / gateways naming

direct_persistence:
- Controllers talk to repositories with no service layer
- Must not invent a missing-service-layer violation

shared_util:
- Layered architecture plus a shared utils import from a controller
- The util import is an intentional cross-cutting dependency, not a layer skip

flat_src:
- Generic src/ files with no layer folders

generic_python:
- Two files with no layer folders; should not invent violations

unsupported_mix:
- One Python file and one unsupported Rust file

malformed_python:
- One valid file and one syntax error

empty_project:
- No source files
