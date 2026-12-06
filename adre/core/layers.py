import os
import re
from collections import Counter


ROLE_ALIASES = {
    "presentation": {
        "routes", "routers", "api", "endpoints", "views", "controllers", "controller",
        "handler", "rest",
        "pages", "screens", "components", "interface", "interfaces",
        "presentation", "presenters", "handlers",
    },
    "application": {
        "services", "service", "business", "use_cases", "usecases",
        "application", "commands", "queries",
    },
    "domain": {
        "domain", "entities", "entity", "value_objects", "models", "model", "schemas",
    },
    "data": {
        "repositories", "repository", "persistence", "infrastructure", "infra",
        "database", "db", "dao", "dal", "gateways", "gateway",
    },
    "shared": {
        "shared", "utils", "dependencies",
    },
}

# Folder names whose meaning depends on where they live. "queries" is a
# CQRS application folder at the top level but SQL inside db/; "models" is
# the domain at the top level but ORM tables inside persistence/.
AMBIGUOUS_ROLE_TOKENS = {
    "queries", "commands", "models", "model", "schemas", "entities", "entity",
    "handlers", "interfaces", "interface",
}

GENERIC_CLUSTER_NAMES = {
    "app", "src", "lib", "core", "pkg", "root", "source", "python", "js", "ts",
    "backend", "frontend", "main", "java", "kotlin", "internal", "cmd", "com", "org",
}

FILENAME_ROLE_SUFFIXES = {
    "controller": "presentation",
    "controllers": "presentation",
    "route": "presentation",
    "routes": "presentation",
    "router": "presentation",
    "handler": "presentation",
    "view": "presentation",
    "service": "application",
    "services": "application",
    "usecase": "application",
    "use_case": "application",
    "repository": "data",
    "repo": "data",
    "dao": "data",
    "gateway": "data",
    "client": "data",
    "model": "domain",
    "entity": "domain",
    "schema": "domain",
}

FORBIDDEN_ROLE_EDGES = {
    ("data", "presentation"),
    ("data", "application"),
    ("domain", "presentation"),
    ("domain", "application"),
    ("domain", "data"),
    ("application", "presentation"),
    ("presentation", "data"),
    ("shared", "presentation"),
    ("shared", "application"),
}

PERSISTENCE_IMPORTS = {
    "sqlite3", "sqlalchemy", "psycopg2", "psycopg", "asyncpg", "pymongo",
    "mongoengine", "peewee", "django.db", "sqlmodel",
    "pg", "mysql", "mysql2", "mongodb", "mongoose", "prisma", "typeorm",
    "sequelize", "knex", "better-sqlite3", "@prisma/client",
}

# Database packages identified by a dotted (JVM, Django) or slashed (Go) prefix.
PERSISTENCE_PREFIXES = (
    "django.db",
    "java.sql", "javax.sql", "javax.persistence", "jakarta.persistence",
    "org.hibernate", "org.springframework.jdbc", "org.springframework.data.jpa",
    "org.springframework.data.mongodb", "org.jooq", "org.mybatis", "com.mongodb",
    "androidx.room", "org.jetbrains.exposed",
    "database/sql", "gorm.io/gorm", "github.com/jmoiron/sqlx", "github.com/jackc/pgx",
    "github.com/lib/pq", "github.com/go-sql-driver/mysql", "go.mongodb.org/mongo-driver",
    "github.com/mattn/go-sqlite3", "entgo.io/ent",
)


def persistence_import_hits(record):
    """Imports of a database driver or ORM package.

    Relative imports and imports that resolve to a project file are local
    modules (e.g. a project's own `pg.py`), not database drivers.
    """
    hits = []
    for detail in (record or {}).get("import_details") or []:
        module = (detail.get("module") or "").strip()
        if not module or module.startswith("."):
            continue
        if detail.get("level"):
            continue
        if detail.get("resolved"):
            continue
        root = module.split("/")[0].split(".")[0]
        if (
            module in PERSISTENCE_IMPORTS
            or root in PERSISTENCE_IMPORTS
            or any(module == prefix or module.startswith(prefix + ".") or module.startswith(prefix + "/")
                   for prefix in PERSISTENCE_PREFIXES)
        ):
            hits.append(detail)
    return hits


def normalize_token(value):
    return (value or "").lower().replace("-", "_")


def path_parts(rel_path):
    normalized = rel_path.replace("\\", "/")
    return [part for part in normalized.split("/") if part and part != "."]


def role_for_token(token):
    token = normalize_token(token)
    for role, aliases in ROLE_ALIASES.items():
        if token in aliases:
            return role
    return None


def role_from_filename(filename):
    stem = os.path.splitext(filename)[0]
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", stem)
    parts = [normalize_token(part) for part in re.split(r"[_\.\-]+", split_camel) if part]
    if not parts:
        return None
    return FILENAME_ROLE_SUFFIXES.get(parts[-1])


def label_file(rel_path):
    parts = path_parts(rel_path)
    filename = parts[-1] if parts else rel_path
    folders = parts[:-1]

    role_folders = [
        (normalize_token(folder), role_for_token(folder))
        for folder in folders
        if role_for_token(folder)
    ]
    if role_folders:
        cluster, role = role_folders[-1]
        if cluster in AMBIGUOUS_ROLE_TOKENS:
            # app/db/queries is database code and app/api/schemas is API code:
            # an ambiguous inner folder takes the role of the nearest
            # unambiguous layer folder that contains it.
            for outer_cluster, outer_role in reversed(role_folders[:-1]):
                if outer_cluster not in AMBIGUOUS_ROLE_TOKENS:
                    if outer_role != role:
                        cluster, role = outer_cluster, outer_role
                    break
        return {
            "cluster": cluster,
            "role": role,
        }

    filename_role = role_from_filename(filename)
    if filename_role:
        stem = os.path.splitext(filename)[0]
        split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", stem)
        parts_from_name = [normalize_token(part) for part in re.split(r"[_\.\-]+", split_camel) if part]
        cluster = parts_from_name[-1] if parts_from_name else filename_role
        return {
            "cluster": cluster,
            "role": filename_role,
        }

    if folders:
        meaningful = [
            normalize_token(part)
            for part in folders
            if normalize_token(part) not in GENERIC_CLUSTER_NAMES
        ]
        cluster = meaningful[-1] if meaningful else normalize_token(folders[-1])
        return {
            "cluster": cluster,
            "role": "unknown",
        }

    return {
        "cluster": "root",
        "role": "unknown",
    }


def filename_role_token(filename):
    stem = os.path.splitext(filename)[0]
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", stem)
    parts = [normalize_token(part) for part in re.split(r"[_\.\-]+", split_camel) if part]
    if not parts:
        return None
    token = parts[-1]
    if token in FILENAME_ROLE_SUFFIXES:
        return token
    return None


def refine_relationship_clusters(dependency_graph, resolved_graph):
    """Split a physical cluster when filename roles differ AND imports connect them.

    Folder names stay the physical cluster. Architectural roles are assigned from
    proven internal relationships (service → client/repository), not from a lone
    service.py filename. Returns the number of files reassigned.
    """
    files_by_cluster = {}
    for file_path, record in dependency_graph.items():
        cluster = record.get("cluster") or "root"
        files_by_cluster.setdefault(cluster, []).append(file_path)

    reassigned = 0
    for cluster, files in files_by_cluster.items():
        if len(files) < 2:
            continue
        if "/" in cluster:
            continue
        groups = {"application": [], "data": [], "other": []}
        tokens = {"application": [], "data": []}
        for file_path in files:
            token = filename_role_token(os.path.basename(file_path))
            role = FILENAME_ROLE_SUFFIXES.get(token) if token else None
            if role in {"application", "data"}:
                groups[role].append(file_path)
                tokens[role].append(token)
            else:
                groups["other"].append(file_path)
        if not groups["application"] or not groups["data"]:
            continue

        application_files = set(groups["application"])
        data_files = set(groups["data"])
        physical = set(files)
        internal_edges = 0
        for source in groups["application"]:
            for target in resolved_graph.get(source) or []:
                if target in data_files:
                    internal_edges += 1
        if internal_edges < 1:
            continue

        inbound = 0
        for source, targets in resolved_graph.items():
            if source in physical:
                continue
            for target in targets:
                if target in application_files:
                    inbound += 1
                    break
        if inbound < 1 and len(groups["application"]) < 2:
            continue

        application_token = Counter(tokens["application"]).most_common(1)[0][0]
        data_token = Counter(tokens["data"]).most_common(1)[0][0]
        for file_path in groups["application"]:
            record = dependency_graph[file_path]
            record["physical_cluster"] = cluster
            record["cluster"] = "{0}/{1}".format(cluster, application_token)
            record["role"] = "application"
            record["layer"] = record["cluster"]
            record["relationship_split"] = True
            reassigned += 1
        for file_path in groups["data"]:
            record = dependency_graph[file_path]
            record["physical_cluster"] = cluster
            record["cluster"] = "{0}/{1}".format(cluster, data_token)
            record["role"] = "data"
            record["layer"] = record["cluster"]
            record["relationship_split"] = True
            reassigned += 1
    return reassigned


def get_layer(rel_path, rules=None):
    if rules:
        aliases = rules.get("layer_aliases") or {}
        parts = {normalize_token(part) for part in path_parts(rel_path)}
        for layer, layer_aliases in aliases.items():
            if parts & set(layer_aliases):
                return layer
    return label_file(rel_path)["cluster"]


def established_pattern_from_roles(present_roles):
    sequence = []
    for role in ("presentation", "application", "domain", "data"):
        if role in present_roles:
            sequence.append(role)
    if len(sequence) >= 2:
        return " -> ".join(sequence)
    return ""
