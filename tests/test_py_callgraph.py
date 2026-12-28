from pathlib import Path

from pqreadiness.detect import py_callgraph


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_direct_call_and_reachability_from_public_entry(tmp_path):
    write(tmp_path, "app.py", (
        "def entry():\n"
        "    return helper()\n"
        "\n"
        "def helper():\n"
        "    return _leaf()\n"
        "\n"
        "def _leaf():\n"
        "    return 1\n"
        "\n"
        "def _dead():\n"
        "    return _leaf()\n"
    ))
    graph = py_callgraph.build(tmp_path)
    assert any(e.kind == "direct" and e.callee == "app:helper" for e in graph.edges)
    reachable = graph.reachable_from_entries()
    assert "app:entry" in reachable and "app:_leaf" in reachable
    assert "app:_dead" not in reachable
    assert _names(graph, "app:_leaf") == ["_dead", "helper"]


def _names(graph, callee):
    return sorted(edge.caller.split(":")[1] for edge in graph.callers(callee))


def test_cross_module_import_is_followed(tmp_path):
    write(tmp_path, "crypto/helpers.py", (
        "def wrap(data):\n"
        "    return hashlib.md5(data)\n"
        "\n"
        "import hashlib\n"
    ))
    write(tmp_path, "crypto/api.py", (
        "from .helpers import wrap as do_digest\n"
        "\n"
        "def handle(data):\n"
        "    return do_digest(data)\n"
    ))
    graph = py_callgraph.build(tmp_path, exclude_tests=True)
    edges = [e for e in graph.edges if e.caller == "crypto.api:handle"]
    assert edges and edges[0].callee == "crypto.helpers:wrap"
    assert edges[0].kind == "cross-module"
    assert "crypto.helpers:wrap" in graph.reachable_from_entries()


def test_method_constructor_and_virtual_dispatch(tmp_path):
    write(tmp_path, "svc.py", (
        "class Base:\n"
        "    def sign(self, data):\n"
        "        return data\n"
        "\n"
        "class Impl(Base):\n"
        "    def __init__(self):\n"
        "        self.ready = True\n"
        "    def sign(self, data):\n"
        "        return self._finish(data)\n"
        "    def _finish(self, data):\n"
        "        return data\n"
        "\n"
        "def run(data):\n"
        "    impl = Impl()\n"
        "    return impl.sign(data)\n"
        "\n"
        "class Other:\n"
        "    def sign(self, data):\n"
        "        return data\n"
    ))
    graph = py_callgraph.build(tmp_path)
    assert any(e.kind == "constructor" and e.callee == "svc:Impl.__init__"
               for e in graph.edges)
    assert any(e.kind == "method" and e.callee == "svc:Impl.sign"
               for e in graph.edges if e.caller == "svc:run")
    assert any(e.kind == "method" and e.callee == "svc:Impl._finish"
               for e in graph.edges if e.caller == "svc:Impl.sign")


def test_virtual_call_on_self_is_marked_uncertain(tmp_path):
    write(tmp_path, "v.py", (
        "class A:\n"
        "    def run(self):\n"
        "        return self._hook()\n"
        "\n"
        "class B:\n"
        "    def _hook(self):\n"
        "        return 1\n"
    ))
    graph = py_callgraph.build(tmp_path)
    virtual = [e for e in graph.edges if e.kind == "virtual"]
    assert virtual and virtual[0].callee == "v:B._hook"
    assert virtual[0].certain is False
    assert "v:B._hook" not in graph.reachable_from_entries()
    assert "v:B._hook" in graph.reachable_from_entries(include_uncertain=True)


def test_dynamic_dispatch_is_recorded_not_guessed(tmp_path):
    write(tmp_path, "dyn.py", (
        "def run(backend, data):\n"
        "    return backend.encrypt(data)\n"
        "\n"
        "class Backend:\n"
        "    def encrypt(self, data):\n"
        "        return data\n"
    ))
    graph = py_callgraph.build(tmp_path)
    assert not any(e.callee == "dyn:Backend.encrypt" for e in graph.edges)
    site = [u for u in graph.unresolved if u.caller == "dyn:run"]
    assert site and "receiver type is unknown" in site[0].reason


def test_callback_argument_edge_is_uncertain(tmp_path):
    write(tmp_path, "cb.py", (
        "def apply(values, fn):\n"
        "    return fn(values)\n"
        "\n"
        "def transform(values):\n"
        "    return values\n"
        "\n"
        "def run(values):\n"
        "    return apply(values, transform)\n"
    ))
    graph = py_callgraph.build(tmp_path)
    callbacks = [e for e in graph.edges if e.kind == "callback"]
    assert callbacks and callbacks[0].caller == "cb:run"
    assert callbacks[0].callee == "cb:transform"
    assert callbacks[0].certain is False


def test_crypto_call_sites_name_their_caller(tmp_path):
    write(tmp_path, "hash.py", (
        "import hashlib\n"
        "\n"
        "def digest(data):\n"
        "    return hashlib.md5(data)\n"
    ))
    graph = py_callgraph.build(tmp_path)
    sites = graph.crypto_callers("MD5")
    assert sites and sites[0].caller == "hash:digest"
    assert sites[0].line == 4


def test_virtual_dispatch_links_every_implementation_uncertain(tmp_path):
    write(tmp_path, "multi.py", (
        "class A:\n"
        "    def _hook(self, data):\n"
        "        return data\n"
        "\n"
        "class B:\n"
        "    def _hook(self, data):\n"
        "        return data\n"
        "\n"
        "class C:\n"
        "    def run(self, data):\n"
        "        return self._hook(data)\n"
    ))
    graph = py_callgraph.build(tmp_path)
    calls = [e for e in graph.edges if e.caller == "multi:C.run"]
    assert {e.callee for e in calls} == {"multi:A._hook", "multi:B._hook"}
    assert all(e.kind == "virtual" and e.certain is False for e in calls)


def test_super_call_resolves_base_method(tmp_path):
    write(tmp_path, "sup.py", (
        "class Base:\n"
        "    def setup(self, data):\n"
        "        return data\n"
        "\n"
        "class Child(Base):\n"
        "    def run(self, data):\n"
        "        return super().setup(data)\n"
    ))
    graph = py_callgraph.build(tmp_path)
    calls = [e for e in graph.edges if e.caller == "sup:Child.run"]
    assert any(e.callee == "sup:Base.setup" and e.kind == "method"
               for e in calls)


def test_imported_class_constructor_is_linked(tmp_path):
    write(tmp_path, "impl.py", (
        "class Impl:\n"
        "    def __init__(self, data):\n"
        "        self.value = data\n"
    ))
    write(tmp_path, "main.py", (
        "from impl import Impl\n"
        "\n"
        "def run(data):\n"
        "    return Impl(data)\n"
    ))
    graph = py_callgraph.build(tmp_path)
    calls = [e for e in graph.edges if e.caller == "main:run"]
    assert calls and calls[0].callee == "impl:Impl.__init__"
    assert calls[0].kind == "constructor"
