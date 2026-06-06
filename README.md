# Architect Drift Reviewer

A system that analyzes how software architecture changes over time, detects structural risks, and enforces architecture rules in pull requests.

---

## What it does

Architect Drift Reviewer analyzes a codebase and detects:

- Dependency cycles
- Layer violations (routes → services → models rules)
- Hotspots (over-dependent files)
- Architecture drift over time (Git history)
- Risky pull requests before merge

---

## Key Features

### Static Analysis
- Dependency graph generation
- Cycle detection
- Layer violation detection
- Hotspot identification

### Adaptive Architecture Detection
- Automatically detects architecture style (e.g. layered backend)
- Adjusts rules dynamically per project

### Git Intelligence
- Tracks architecture changes over time
- Detects when and where degradation starts
- Builds architecture history timeline

### PR Enforcement
- Analyzes pull requests before merge
- Blocks risky architectural changes
- CI/CD integration ready (GitHub Actions included)

---

## CLI Usage

bash ./architect analyze <project_path> ./architect report <project_path> ./architect compare <path1> <path2> ./architect git-drift <project_path> ./architect history <project_path> ./architect pr-check <base> <head> 

---

## Example

bash ./architect analyze examples/test_project 

---

## Architecture Intelligence

The system evolves analysis across 3 layers:

- Phase 2: Adaptive architecture detection
- Phase 3: Git-based architecture evolution tracking
- Phase 4: Pull request enforcement engine

---

## Goal

To prevent architecture degradation before it reaches production.

---

## Status

This is an active research + product system.