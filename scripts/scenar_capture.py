"""Run a prepared Scenar dataset with one private observer sidecar per generation."""

import argparse
import json
from pathlib import Path

from scenar_grading import digest
from scenar_observer import Policy, private_parent, private_stream


def run(dataset, backend, policy, directory):
    from scenar.backend import backend_command
    from scenar.datasets.matrix import load_dataset, run_dataset

    if directory.resolve().is_relative_to(dataset.resolve()):
        raise ValueError("Choose a private sidecar location outside the dataset")
    policy = policy.resolve(strict=True)
    policy_digest = digest(policy)
    Policy.model_validate_json(policy.read_bytes())
    planned = {case.id for case in load_dataset(dataset).cases}
    private_parent(directory, restricted=False)
    directory.mkdir(mode=0o700)
    directory = directory.resolve()
    observer = Path(__file__).with_name("scenar_observer.py").resolve()
    sidecars = {}

    def command(root, *args):
        command_line = backend_command(root, *args)
        if args[:1] != ("generate",):
            return command_line
        native = Path(args[args.index("--output") + 1])
        case = native.parents[1].name
        expected = dataset / "private/attempts" / case / "private/native"
        if (
            case not in planned
            or native.resolve() != expected.resolve()
            or case in sidecars
        ):
            raise ValueError("Unknown or repeated Scenar generation stage")
        sidecars[case] = directory / f"{case}.ndjson"
        # Preserve the backend project and interpreter selected by Scenar.
        executable = command_line.index("eforge")
        return [
            *command_line[:executable],
            "python",
            str(observer),
            str(policy),
            str(sidecars[case]),
            *args,
        ]

    run_dataset(dataset, backend=backend, command_factory=command)
    if digest(policy) != policy_digest:
        raise ValueError("Authorization policy changed during capture")
    receipt = {
        "manifest_sha256": digest(dataset / "manifest.json"),
        "policy_sha256": policy_digest,
        "observers": {
            case: {"path": path.name, "sha256": digest(path)}
            for case, path in sidecars.items()
            if path.is_file()
        },
    }
    with private_stream(directory / "capture-receipt.json") as out:
        json.dump(receipt, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dataset", type=Path, help="fresh prepared Scenar dataset")
    cli.add_argument("backend", type=Path, help="pinned EvidenceForge checkout")
    cli.add_argument("policy", type=Path)
    cli.add_argument(
        "sidecars", type=Path, help="new private directory outside the dataset"
    )
    args = cli.parse_args()
    run(args.dataset.resolve(), args.backend.resolve(), args.policy, args.sidecars)
