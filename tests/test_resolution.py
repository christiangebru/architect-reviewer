"""Import parsing and resolution recall: multi-line JS/TS imports,
tsconfig/jsconfig path aliases, and Python `from pkg import submodule`."""
import os
import shutil
import tempfile
import unittest

from adre.analyzers.architecture import analyze_project_architecture
from adre.core.baseline import compare_to_baseline
from adre.graph.dependencies import build_graph, build_project_index
from adre.parsers.javascript import parse_javascript_file, strip_comments
from tests.test_baseline import write_tree


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = os.path.join(ROOT, ".test-scratch")


class TreeCase(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.root = tempfile.mkdtemp(prefix="architect-resolution-", dir=SCRATCH)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def edges(self, files):
        write_tree(self.root, files)
        graph, _meta = build_project_index(self.root, persist_cache=False, reuse_cache=False)
        resolved = build_graph(graph)
        return {source: sorted(targets) for source, targets in resolved.items()}, graph

    def parse(self, source, name="a.ts"):
        write_tree(self.root, {name: source})
        return parse_javascript_file(os.path.join(self.root, name), name)


class JavaScriptParsingTests(TreeCase):
    def test_multiline_named_import(self):
        record = self.parse(
            "import {\n"
            "  getUser,\n"
            "  type User,\n"
            "} from './user';\n"
        )
        self.assertEqual(record["imports"], ["./user"])
        self.assertEqual(record["import_details"][0]["line"], 1)

    def test_all_import_forms(self):
        record = self.parse(
            "import def, { a as b } from './one'\n"
            "import * as ns from \"./two\"\n"
            "import type { T } from './three'\n"
            "import './side-effect'\n"
            "export {\n  x,\n} from './four'\n"
            "export * from './five'\n"
            "const r = require('./six')\n"
            "const lazy = () => import('./seven')\n"
            "import fs = require('./eight')\n"
        )
        self.assertEqual(
            record["imports"],
            ["./one", "./two", "./three", "./side-effect", "./four", "./five", "./six", "./seven", "./eight"],
        )
        lines = {detail["module"]: detail["line"] for detail in record["import_details"]}
        self.assertEqual(lines["./four"], 5)
        self.assertEqual(lines["./five"], 8)

    def test_comments_are_ignored_but_strings_are_kept(self):
        record = self.parse(
            "// import { a } from './commented'\n"
            "/* import b from './block'\n"
            "   still comment */\n"
            "const url = 'http://example.com/x' // trailing\n"
            "import c from './real'\n"
        )
        self.assertEqual(record["imports"], ["./real"])
        self.assertEqual(record["import_details"][0]["line"], 5)

    def test_asi_style_export_does_not_swallow_next_import(self):
        record = self.parse(
            "export const value = 1\n"
            "import thing from './thing'\n"
        )
        self.assertEqual(record["imports"], ["./thing"])
        self.assertEqual(record["import_details"][0]["line"], 2)

    def test_strip_comments_preserves_line_count(self):
        source = "a /* x\ny\nz */ b // c\nd"
        self.assertEqual(strip_comments(source).count("\n"), source.count("\n"))


class JavaScriptResolutionTests(TreeCase):
    def test_multiline_import_creates_edge(self):
        edges, _ = self.edges({
            "src/a.ts": "import {\n  x,\n  y,\n} from './b';\n",
            "src/b.ts": "export const x = 1, y = 2;\n",
        })
        self.assertEqual(edges["src/a.ts"], ["src/b.ts"])

    def test_esm_js_extension_maps_to_ts_source(self):
        edges, _ = self.edges({
            "src/a.ts": "import { x } from './b.js';\n",
            "src/b.ts": "export const x = 1;\n",
            "src/c.mts": "import { x } from './d.mjs';\n",
            "src/d.mts": "export const x = 1;\n",
        })
        self.assertEqual(edges["src/a.ts"], ["src/b.ts"])
        self.assertEqual(edges["src/c.mts"], ["src/d.mts"])

    def test_tsconfig_paths_alias(self):
        edges, graph = self.edges({
            "tsconfig.json": (
                "{\n"
                "  // JSONC comments and trailing commas are allowed\n"
                "  \"compilerOptions\": {\n"
                "    \"baseUrl\": \".\",\n"
                "    \"paths\": {\n"
                "      \"@/*\": [\"src/*\"],\n"
                "      \"@db\": [\"src/db/index.ts\"],\n"
                "    },\n"
                "  },\n"
                "}\n"
            ),
            "src/controllers/user.controller.ts": (
                "import { UserService } from '@/services/user.service';\n"
                "import { db } from '@db';\n"
                "import React from 'react';\n"
            ),
            "src/services/user.service.ts": "export class UserService {}\n",
            "src/db/index.ts": "export const db = {};\n",
        })
        self.assertEqual(
            edges["src/controllers/user.controller.ts"],
            ["src/db/index.ts", "src/services/user.service.ts"],
        )
        resolution = graph["src/controllers/user.controller.ts"]["module_resolution"]
        self.assertEqual(resolution["config"], "tsconfig.json")

    def test_base_url_bare_imports(self):
        edges, _ = self.edges({
            "jsconfig.json": "{\"compilerOptions\": {\"baseUrl\": \"src\"}}\n",
            "src/routes/users.js": "const svc = require('services/users');\nconst express = require('express');\n",
            "src/services/users.js": "module.exports = {};\n",
        })
        self.assertEqual(edges["src/routes/users.js"], ["src/services/users.js"])

    def test_paths_without_base_url_resolve_from_config_dir(self):
        edges, _ = self.edges({
            "web/tsconfig.json": "{\"compilerOptions\": {\"paths\": {\"~/*\": [\"./app/*\"]}}}\n",
            "web/app/pages/home.tsx": "import { api } from '~/lib/api';\n",
            "web/app/lib/api.ts": "export const api = 1;\n",
        })
        self.assertEqual(edges["web/app/pages/home.tsx"], ["web/app/lib/api.ts"])

    def test_extends_inherits_paths(self):
        edges, _ = self.edges({
            "tsconfig.base.json": "{\"compilerOptions\": {\"baseUrl\": \".\", \"paths\": {\"@shared/*\": [\"packages/shared/src/*\"]}}}\n",
            "packages/api/tsconfig.json": "{\"extends\": \"../../tsconfig.base.json\", \"compilerOptions\": {\"outDir\": \"dist\"}}\n",
            "packages/api/src/handler.ts": "import { log } from '@shared/log';\n",
            "packages/shared/src/log.ts": "export const log = () => {};\n",
        })
        self.assertEqual(edges["packages/api/src/handler.ts"], ["packages/shared/src/log.ts"])

    def test_nearest_config_wins(self):
        edges, _ = self.edges({
            "tsconfig.json": "{\"compilerOptions\": {\"baseUrl\": \".\", \"paths\": {\"@/*\": [\"src/*\"]}}}\n",
            "tools/tsconfig.json": "{\"compilerOptions\": {\"strict\": true}}\n",
            "tools/script.ts": "import { x } from '@/x';\n",
            "src/x.ts": "export const x = 1;\n",
            "src/y.ts": "import { x } from '@/x';\n",
        })
        self.assertEqual(edges["tools/script.ts"], [])
        self.assertEqual(edges["src/y.ts"], ["src/x.ts"])

    def test_most_specific_paths_pattern_wins(self):
        edges, _ = self.edges({
            "tsconfig.json": (
                "{\"compilerOptions\": {\"baseUrl\": \".\", \"paths\": {"
                "\"@/*\": [\"src/*\"], \"@/core/*\": [\"lib/core/*\"]}}}\n"
            ),
            "src/a.ts": "import { c } from '@/core/c';\n",
            "src/core/c.ts": "export const c = 'wrong';\n",
            "lib/core/c.ts": "export const c = 'right';\n",
        })
        self.assertEqual(edges["src/a.ts"], ["lib/core/c.ts"])

    def test_invalid_tsconfig_is_ignored(self):
        edges, _ = self.edges({
            "tsconfig.json": "{ not json",
            "src/a.ts": "import { b } from './b';\nimport { c } from '@/c';\n",
            "src/b.ts": "export const b = 1;\n",
        })
        self.assertEqual(edges["src/a.ts"], ["src/b.ts"])


class PythonResolutionTests(TreeCase):
    def test_from_package_import_submodule_in_namespace_package(self):
        edges, _ = self.edges({
            "app/services/user_service.py": "from app.repositories import user_repository\n",
            "app/repositories/user_repository.py": "X = 1\n",
        })
        self.assertEqual(edges["app/services/user_service.py"], ["app/repositories/user_repository.py"])

    def test_submodule_preferred_over_top_level_init(self):
        edges, _ = self.edges({
            "app/__init__.py": "",
            "app/services/user_service.py": "from app.repositories import user_repository\n",
            "app/repositories/user_repository.py": "X = 1\n",
        })
        self.assertEqual(edges["app/services/user_service.py"], ["app/repositories/user_repository.py"])

    def test_package_attribute_and_submodule(self):
        edges, _ = self.edges({
            "app/repositories/__init__.py": "REGISTRY = {}\n",
            "app/repositories/user_repository.py": "X = 1\n",
            "app/services/a.py": "from app.repositories import REGISTRY\n",
            "app/services/b.py": "from app.repositories import user_repository\n",
            "app/services/c.py": "from app.repositories import REGISTRY, user_repository\n",
        })
        self.assertEqual(edges["app/services/a.py"], ["app/repositories/__init__.py"])
        self.assertEqual(edges["app/services/b.py"], ["app/repositories/user_repository.py"])
        self.assertEqual(
            edges["app/services/c.py"],
            ["app/repositories/__init__.py", "app/repositories/user_repository.py"],
        )

    def test_relative_from_dot_import_sibling(self):
        edges, _ = self.edges({
            "pkg/__init__.py": "",
            "pkg/a.py": "from . import b\nfrom .c import thing\n",
            "pkg/b.py": "X = 1\n",
            "pkg/c.py": "thing = 1\n",
        })
        self.assertEqual(edges["pkg/a.py"], ["pkg/b.py", "pkg/c.py"])

    def test_src_layout_submodule(self):
        edges, _ = self.edges({
            "src/shop/routes/orders.py": "from shop.services import order_service\n",
            "src/shop/services/order_service.py": "X = 1\n",
        })
        self.assertEqual(edges["src/shop/routes/orders.py"], ["src/shop/services/order_service.py"])

    def test_plain_import_unchanged(self):
        edges, _ = self.edges({
            "pkg/__init__.py": "",
            "pkg/sub/__init__.py": "",
            "pkg/sub/mod.py": "X = 1\n",
            "pkg/user.py": "import pkg.sub.mod\nimport json\n",
        })
        self.assertEqual(edges["pkg/user.py"], ["pkg/sub/mod.py"])

    def test_import_line_points_at_submodule_import(self):
        _edges, graph = self.edges({
            "app/services/s.py": "import os\n\nfrom app.repositories import user_repository\n",
            "app/repositories/user_repository.py": "X = 1\n",
        })
        from adre.analyzers.findings import import_line_for_file
        self.assertEqual(
            import_line_for_file(graph["app/services/s.py"], "app/repositories/user_repository.py"),
            3,
        )


TS_LAYERED = {
    "tsconfig.json": "{\"compilerOptions\": {\"baseUrl\": \".\", \"paths\": {\"@/*\": [\"src/*\"]}}}\n",
    "src/controllers/user.controller.ts": (
        "import {\n  UserService,\n} from '@/services/user.service';\n"
        "export class UserController { constructor(private s: UserService) {} }\n"
    ),
    "src/controllers/order.controller.ts": (
        "import {\n  OrderService,\n} from '@/services/order.service';\n"
        "export class OrderController { constructor(private s: OrderService) {} }\n"
    ),
    "src/services/user.service.ts": (
        "import {\n  UserRepository,\n} from '@/repositories/user.repository';\n"
        "export class UserService { constructor(private r: UserRepository) {} }\n"
    ),
    "src/services/order.service.ts": (
        "import {\n  OrderRepository,\n} from '@/repositories/order.repository';\n"
        "export class OrderService { constructor(private r: OrderRepository) {} }\n"
    ),
    "src/repositories/user.repository.ts": "import { PrismaClient } from '@prisma/client';\nexport class UserRepository {}\n",
    "src/repositories/order.repository.ts": "import { PrismaClient } from '@prisma/client';\nexport class OrderRepository {}\n",
}


class AliasedLayeredDriftTests(TreeCase):
    def test_layer_skip_through_alias_is_detected(self):
        write_tree(self.root, TS_LAYERED)
        baseline = analyze_project_architecture(self.root, persist_cache=False, reuse_cache=False)["architecture"]
        self.assertTrue(baseline["enough_structure"], baseline.get("notes"))
        write_tree(self.root, {
            "src/controllers/admin.controller.ts": (
                "import {\n  UserRepository,\n} from '@/repositories/user.repository';\n"
                "export class AdminController { constructor(private r: UserRepository) {} }\n"
            ),
        })
        comparison = compare_to_baseline(
            baseline,
            analyze_project_architecture(self.root, persist_cache=False, reuse_cache=False),
        )
        skips = [item for item in comparison["drift"] if item["issue_type"] == "layer_skip"]
        self.assertEqual(len(skips), 1, comparison["drift"])
        self.assertEqual(skips[0]["file"], "src/controllers/admin.controller.ts")
        self.assertEqual(skips[0]["line"], 1)


if __name__ == "__main__":
    unittest.main()
