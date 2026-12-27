#!/usr/bin/env python3
"""Fail on workflow files Forgejo would refuse: YAML that does not parse (an unquoted ': ' in a step name, a bad indent) or has a duplicate key
(PyYAML silently keeps the last one; Forgejo/act refuse or misread it). A refused file runs NO job and leaves no log, so the failure is silent
in the run list: this lint makes it loud. Usage: ci/lint-workflow-yaml.py [FILE...]   (default: .forgejo/workflows/*.yml|yaml and .github/workflows/*)"""
import glob, os, sys
try:
    import yaml
except ImportError:
    print("lint-workflow-yaml: python3-yaml missing"); sys.exit(2)


class Strict(yaml.SafeLoader):
    pass


def _map(loader, node, deep=False):
    seen = {}
    for k, _v in node.value:
        key = loader.construct_object(k, deep=True)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, "duplicate key %r (first at line %d)" % (key, seen[key] + 1), k.start_mark)
        seen[key] = k.start_mark.line
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _map)


def main(argv):
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    files = argv or sorted(f for pat in (".forgejo/workflows/*.yml", ".forgejo/workflows/*.yaml", ".github/workflows/*.yml", ".github/workflows/*.yaml")
                           for f in glob.glob(os.path.join(root, pat)))
    bad = 0
    for f in files:
        try:
            with open(f) as fh:
                doc = yaml.load(fh, Loader=Strict)
            if not isinstance(doc, dict) or "jobs" not in doc:
                raise ValueError("no top-level mapping with 'jobs'")
        except (yaml.YAMLError, ValueError) as e:
            bad += 1
            print("%s: %s" % (os.path.relpath(f, root), str(e).replace("\n", " ")))
    print("lint-workflow-yaml: %s (%d file(s))" % ("FAIL" if bad else "ok", len(files)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
