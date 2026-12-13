"""Offline assertions that production image builds use immutable inputs."""

from pathlib import Path
import re
import shlex
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERS_ROOT = REPO_ROOT / "containers"
COMPOSE_FILE = REPO_ROOT / "compose.yml"
STACK_SCRIPT = REPO_ROOT / "osint-stack.sh"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "synthetic-tests.yml"

SERVICE_IMAGE_VARIABLE = {
    "sentinel-dvpn": "IMG_SENTINEL",
    "spiderfoot": "IMG_SPIDERFOOT",
    "searxng": "IMG_SEARXNG",
    "archivebox": "IMG_ARCHIVEBOX",
    "hub": "IMG_HUB",
    "socmint": "IMG_SOCMINT",
    "renderer": "IMG_RENDERER",
    "forensics": "IMG_FORENSICS",
    "tor": "IMG_TOR",
    "darkweb": "IMG_DARKWEB",
    "netrecon": "IMG_NETRECON",
    "portainer": "IMG_PORTAINER",
}


def _service_blocks(text):
    blocks = {}
    current_name = None
    current_lines = []
    for line in text.splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)
        if match:
            if current_name is not None:
                blocks[current_name] = "\n".join(current_lines)
            current_name = match.group(1)
            current_lines = []
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        blocks[current_name] = "\n".join(current_lines)
    return blocks


def _compose_service_images():
    services = _service_blocks(COMPOSE_FILE.read_text(encoding="utf-8"))
    images = {}
    for name, block in services.items():
        match = re.search(r"(?m)^    image:\s*([^\s#]+)", block)
        if match:
            images[name] = match.group(1).strip("\"'")
    return services, images


def _compose_build_context(block):
    match = re.search(
        r"(?m)^    build:\s*\n      context:\s*([^\s#]+)",
        block,
    )
    return match.group(1) if match else None


def _stack_image_variables():
    script = STACK_SCRIPT.read_text(encoding="utf-8")
    return dict(re.findall(r'(?m)^([A-Z][A-Z0-9_]*)="([^"\n]+)"\s*$', script))


def _is_versioned_digest(reference):
    if "@sha256:" not in reference:
        return False
    name_tag, digest = reference.rsplit("@sha256:", 1)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    component = name_tag.rsplit("/", 1)[-1]
    if ":" not in component:
        return False
    tag = component.rsplit(":", 1)[1]
    if tag.lower() in {"latest", "stable", "edge", "nightly", "rolling", "main"}:
        return False
    return bool(re.match(r"^(?:v)?\d", tag))


def _logical_lines(text):
    return re.sub(r"\\\s*\n", " ", text).splitlines()


def _package_arguments(args):
    packages = []
    skip_next = False
    for token in shlex.split(args):
        if skip_next:
            skip_next = False
            continue
        if token in {"-o", "-t", "--repository", "--repositories-file", "--virtual"}:
            skip_next = True
            continue
        if token.startswith("-"):
            continue
        if token in {"&&", ";"}:
            break
        packages.append(token)
    return packages


def _install_commands(containerfile_text, manager):
    command = "apt-get" if manager == "apt" else "apk"
    operation = "install" if manager == "apt" else "add"
    found = []
    for line in _logical_lines(containerfile_text):
        if not re.match(r"^\s*RUN\s+", line):
            continue
        for match in re.finditer(rf"\b{command}\s+{operation}\b(.*)", line):
            args = re.split(r"\s+&&\s+|\s+;\s*", match.group(1), maxsplit=1)[0]
            found.append(_package_arguments(args))
    return found


def _lock_file(container_dir, lock_reference):
    basename = Path(lock_reference).name
    candidates = [path for path in container_dir.rglob(basename) if path.is_file()]
    return candidates[0] if candidates else None


def _assert_hashed_requirements(test_case, lock_path):
    test_case.assertIsNotNone(lock_path, "pip -r target must be present in the build context")
    text = lock_path.read_text(encoding="utf-8")
    statements = []
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if current:
            current += " "
        current += line.rstrip("\\").strip()
        if line.endswith("\\"):
            continue
        statements.append(current)
        current = ""
    if current:
        statements.append(current)
    requirements = [line for line in statements if not line.startswith("-")]
    test_case.assertTrue(requirements, f"{lock_path} has no locked requirements")
    for requirement in requirements:
        test_case.assertRegex(
            requirement,
            r"^[A-Za-z0-9][A-Za-z0-9_.-]*(?:\[[A-Za-z0-9_,.-]+\])?==[^\s;]+",
            f"requirement is not version-pinned with ==: {requirement}",
        )
        test_case.assertRegex(
            requirement,
            r"--hash=sha256:[0-9a-f]{64}",
            f"requirement has no SHA-256 lock hash: {requirement}",
        )


class ReproducibleBuildInputTests(unittest.TestCase):
    def test_synthetic_ci_actions_and_language_runtimes_are_pinned(self):
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(workflow, r"(?m)^\s*runs-on:\s*ubuntu-24\.04\s*$")
        action_lines = [
            line.strip()
            for line in workflow.splitlines()
            if re.match(r"^\s*uses:\s*", line)
        ]
        self.assertTrue(action_lines, "workflow must use reviewed actions")
        for line in action_lines:
            with self.subTest(action=line):
                self.assertRegex(
                    line,
                    r"^uses:\s*[A-Za-z0-9._/-]+@[0-9a-f]{40}\s+#\s+v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$",
                )
        self.assertRegex(workflow, r"(?m)^\s*python-version:\s*['\"]?3\.11\.18['\"]?\s*$")
        self.assertRegex(workflow, r"(?m)^\s*node-version:\s*['\"]?22\.24\.0['\"]?\s*$")

    def test_python_lock_parser_accepts_pep508_markers(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory(prefix="synthetic-pip-lock-") as temp_dir:
            lock_path = Path(temp_dir) / "requirements.lock"
            lock_path.write_text(
                "synthetic-alpha==1.2.3 ; python_version >= '3.11' \\\n"
                "    --hash=sha256:" + "a" * 64 + "\n"
                "synthetic-beta==2.0.0; python_version < '3.12' --hash=sha256:"
                + "b" * 64
                + "\n",
                encoding="utf-8",
            )
            _assert_hashed_requirements(self, lock_path)

    def test_checked_in_python_locks_have_exact_versions_and_hashes(self):
        lock_files = sorted(CONTAINERS_ROOT.rglob("*requirements*.lock"))
        self.assertGreaterEqual(len(lock_files), 3, "expected the checked-in Python lock files")
        for lock_path in lock_files:
            with self.subTest(path=lock_path.relative_to(REPO_ROOT)):
                _assert_hashed_requirements(self, lock_path)

    def test_netrecon_compose_and_script_context_enclose_go_manifests(self):
        services, _ = _compose_service_images()
        context_text = _compose_build_context(services["netrecon"])
        self.assertEqual(context_text, "./containers/netrecon")
        context = (REPO_ROOT / context_text).resolve()
        for manifest_name in ("go.mod", "go.sum"):
            manifest_path = (context / manifest_name).resolve()
            self.assertTrue(manifest_path.is_relative_to(context))

        stack_script = re.sub(r"\\\s*\n", " ", STACK_SCRIPT.read_text(encoding="utf-8"))
        self.assertRegex(
            stack_script,
            r'should_build_local\s+"\$\{IMG_NETRECON\}"\s+"\$\{SCRIPT_DIR\}/containers/netrecon"',
            "osint-stack.sh fingerprint context must include Go manifests",
        )

    def test_compose_images_are_immutable_and_match_stack_script(self):
        services, images = _compose_service_images()
        stack_images = _stack_image_variables()
        self.assertEqual(set(images), set(SERVICE_IMAGE_VARIABLE))
        self.assertEqual(set(services) & set(SERVICE_IMAGE_VARIABLE), set(SERVICE_IMAGE_VARIABLE))

        for service_name, image in images.items():
            with self.subTest(service=service_name):
                variable = SERVICE_IMAGE_VARIABLE[service_name]
                self.assertEqual(stack_images.get(variable), image)
                if re.search(r"(?m)^    build:\s*$", services[service_name]):
                    self.assertTrue(image.startswith("localhost/"), image)
                    self.assertTrue(image.endswith(":local"), image)
                else:
                    self.assertTrue(
                        _is_versioned_digest(image),
                        f"external Compose image must use a version tag and sha256 digest: {image}",
                    )

    def test_every_containerfile_from_uses_version_and_sha256_digest(self):
        containerfiles = sorted(CONTAINERS_ROOT.rglob("Containerfile"))
        self.assertTrue(containerfiles, "no Containerfiles found")
        base_count = 0
        for path in containerfiles:
            text = path.read_text(encoding="utf-8")
            for line_number, line in enumerate(text.splitlines(), start=1):
                match = re.match(
                    r"^\s*FROM\s+(?:(?:--platform=\S+)\s+)?(\S+)", line
                )
                if not match:
                    continue
                base_count += 1
                image = match.group(1)
                with self.subTest(path=path.relative_to(REPO_ROOT), line=line_number):
                    self.assertTrue(
                        _is_versioned_digest(image),
                        f"FROM must pin a version tag and sha256 digest: {image}",
                    )
        self.assertGreater(base_count, 0)

    def test_os_packages_have_exact_versions_and_dated_official_snapshots(self):
        for path in sorted(CONTAINERS_ROOT.rglob("Containerfile")):
            text = path.read_text(encoding="utf-8")
            for manager in ("apt", "apk"):
                commands = _install_commands(text, manager)
                if not commands:
                    continue
                with self.subTest(path=path.relative_to(REPO_ROOT), manager=manager):
                    packages = [package for command in commands for package in command]
                    self.assertTrue(packages, f"no packages parsed from {manager} install")
                    for package in packages:
                        self.assertRegex(
                            package,
                            r"^[A-Za-z0-9][A-Za-z0-9+_.:-]*=[^=\s]+$",
                            f"{manager} package must have an exact version: {package}",
                        )
                    context_files = [
                        candidate
                        for candidate in path.parent.rglob("*")
                        if candidate.is_file()
                        and candidate.suffix.lower() in {".sources", ".list", ".repositories", ".conf"}
                    ]
                    source_text = text + "\n" + "\n".join(
                        candidate.read_text(encoding="utf-8", errors="replace")
                        for candidate in context_files
                    )
                    if manager == "apt":
                        official_snapshot = re.search(
                            r"https?://snapshot\.debian\.org/archive/[A-Za-z0-9_./-]*20\d{6}T\d{6}Z",
                            source_text,
                        )
                    else:
                        official_snapshot = re.search(
                            r"https?://(?:dl-cdn|archive)\.alpinelinux\.org/[^\s#]*20\d{6}[^\s#]*",
                            source_text,
                        )
                    self.assertIsNotNone(
                        official_snapshot,
                        f"{manager} must use an explicit dated official snapshot source",
                    )

    def test_every_pip_install_consumes_a_hashed_lock(self):
        install_count = 0
        for path in sorted(CONTAINERS_ROOT.rglob("Containerfile")):
            container_text = path.read_text(encoding="utf-8")
            for line in _logical_lines(container_text):
                if not re.match(r"^\s*RUN\s+", line) or not re.search(r"\bpip\s+install\b", line):
                    continue
                install_count += 1
                with self.subTest(path=path.relative_to(REPO_ROOT), command=line):
                    self.assertIn("--require-hashes", line)
                    match = re.search(r"(?:^|\s)(?:-r|--requirement)\s+([^\s]+)", line)
                    self.assertIsNotNone(match, "pip install must refer to a lock file")
                    lock_path = _lock_file(path.parent, match.group(1))
                    self.assertIsNotNone(lock_path, f"lock file missing: {match.group(1)}")
                    self.assertRegex(lock_path.name, r"(?:lock|requirements)(?:\.|$)")
                    _assert_hashed_requirements(self, lock_path)
        self.assertGreater(install_count, 0)

    def test_spiderfoot_is_checked_out_at_an_exact_commit(self):
        path = CONTAINERS_ROOT / "spiderfoot" / "Containerfile"
        text = path.read_text(encoding="utf-8")
        normalized = re.sub(r"\\\s*\n", " ", text)
        commit_match = re.search(
            r"(?m)^ARG\s+SPIDERFOOT_COMMIT=(?:['\"])?([0-9a-f]{40})(?:['\"])?\s*$",
            text,
        )
        self.assertIsNotNone(commit_match, "SpiderFoot must declare an exact 40-hex commit")
        self.assertRegex(normalized, r"\bgit\s+init\b")
        self.assertRegex(
            normalized,
            r"\bgit\s+remote\s+add\s+origin\s+https://github\.com/smicallef/spiderfoot\.git\b",
            "SpiderFoot must use the official GitHub origin",
        )
        self.assertRegex(
            normalized,
            r"\bgit\s+fetch\s+--depth(?:=|\s+)1\s+origin\s+\"?\$\{?SPIDERFOOT_COMMIT\}?\"?",
            "SpiderFoot must fetch the exact commit argument from origin",
        )
        self.assertRegex(
            normalized,
            r"\bgit\s+checkout\s+--detach\s+FETCH_HEAD\b",
            "SpiderFoot must check out the fetched commit detached",
        )
        self.assertRegex(text, r"(?m)^COPY\s+requirements\.lock\s+/opt/spiderfoot/requirements\.lock\s*$")
        lock_path = path.parent / "requirements.lock"
        self.assertTrue(lock_path.is_file(), "SpiderFoot requirements lock must be in build context")
        pip_commands = [
            line for line in _logical_lines(text)
            if re.match(r"^\s*RUN\s+", line) and re.search(r"\bpip\s+install\b", line)
        ]
        self.assertTrue(
            any("--require-hashes" in line and "/opt/spiderfoot/requirements.lock" in line for line in pip_commands),
            "SpiderFoot pip install must consume the copied hashed lock",
        )
        _assert_hashed_requirements(self, lock_path)

    def test_netrecon_go_modules_are_versioned_and_sum_locked(self):
        context = CONTAINERS_ROOT / "netrecon"
        go_mod = context / "go.mod"
        go_sum = context / "go.sum"
        self.assertTrue(go_mod.is_file(), "NetRecon build must include go.mod")
        self.assertTrue(go_sum.is_file(), "NetRecon build must include go.sum")
        mod_text = go_mod.read_text(encoding="utf-8")
        sum_lines = [line.split() for line in go_sum.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertTrue(sum_lines, "go.sum must lock module checksums")
        for fields in sum_lines:
            self.assertEqual(len(fields), 3, f"malformed go.sum entry: {' '.join(fields)}")
            self.assertRegex(fields[1], r"^v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?(?:/go\.mod)?$")
            self.assertRegex(fields[2], r"^h1:[A-Za-z0-9+/]{43}=?$")

        requirements = {}
        inside_require_block = False
        for raw_line in mod_text.splitlines():
            line = raw_line.strip()
            if line == "require (":
                inside_require_block = True
                continue
            if inside_require_block and line == ")":
                inside_require_block = False
                continue
            if line.startswith("require "):
                line = line[len("require "):]
            elif not inside_require_block:
                continue
            fields = line.split()
            if len(fields) >= 2 and not fields[0].startswith("//"):
                module, version = fields[:2]
                self.assertRegex(version, r"^v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
                requirements[module] = version
        for required_module in (
            "github.com/projectdiscovery/subfinder/v2",
            "github.com/projectdiscovery/httpx",
        ):
            self.assertIn(required_module, requirements)
        checksums = {(fields[0], fields[1]) for fields in sum_lines}
        for module, version in requirements.items():
            with self.subTest(module=module):
                self.assertTrue(
                    (module, version) in checksums or (module, version + "/go.mod") in checksums,
                    f"go.sum missing checksum for {module}@{version}",
                )

        containerfile = (context / "Containerfile").read_text(encoding="utf-8")
        self.assertRegex(containerfile, r"(?m)^COPY\s+go\.mod\s+go\.sum\s+")
        self.assertRegex(containerfile, r"(?m)^RUN\s+.*go\s+mod\s+(?:download|verify)\b")
        self.assertNotRegex(containerfile, r"(?m)^RUN\s+.*go\s+install\s+[^\n]*@v?[^\s]+")

        services, _ = _compose_service_images()
        netrecon_context = _compose_build_context(services["netrecon"])
        self.assertEqual(netrecon_context, "./containers/netrecon")
        self.assertTrue(go_mod.resolve().is_relative_to((REPO_ROOT / netrecon_context).resolve()))
        self.assertTrue(go_sum.resolve().is_relative_to((REPO_ROOT / netrecon_context).resolve()))
        stack_script = re.sub(r"\\\s*\n", " ", STACK_SCRIPT.read_text(encoding="utf-8"))
        self.assertRegex(
            stack_script,
            r'should_build_local\s+"\$\{IMG_NETRECON\}"\s+"\$\{SCRIPT_DIR\}/containers/netrecon"',
            "osint-stack.sh build fingerprint context must include Go manifests",
        )


if __name__ == "__main__":
    unittest.main()
