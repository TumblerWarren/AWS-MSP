"""Trusted entry point for central onboarding verification (never executed from a target checkout)."""
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

import hcl2


def require(ok, message):
    if not ok:
        raise ValueError(message)


def relative(value, *, root=False):
    if root and value == ".":
        return "."
    require(isinstance(value, str) and len(value) <= 512 and
            all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", part) for part in value.split("/")),
            "Expected a repository-relative path")
    return value


def inputs():
    target = json.loads(os.environ["MSP_TARGET"])
    patterns = {
        "repo": r"[\w.-]+/[\w.-]+", "revision": r"[a-f0-9]{40}",
        "workspace": r"[A-Za-z0-9_-]+", "account_id": r"[0-9]{12}",
        "region": r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", "state_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
    }
    for key, pattern in patterns.items():
        require(re.fullmatch(pattern, target[key], re.ASCII), f"Invalid target {key}")
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,96}", os.environ["MSP_VERIFICATION_ID"]), "Invalid verification ID")
    require(re.fullmatch(r"arn:aws:iam::" + target["account_id"] + r":role/[\w/+=,.@-]+", target["plan_role_arn"]),
            "Plan role and expected account disagree")
    relative(target["root"], root=True)
    relative(target["state_key"])
    require(isinstance(target["var_files"], list) and len(target["var_files"]) <= 20, "Invalid variable files")
    for name in target["var_files"]:
        require(relative(name).endswith((".tfvars", ".tfvars.json")), "Expected Terraform variable file")
    return target


def checked_path(base, path):
    require(path.is_relative_to(base) and path.resolve() == path, "Target path escapes checkout or traverses a link")
    return path


def copy_config(base, projection, target):
    """Project reviewed HCL and referenced local modules into a new, clean directory."""
    root = checked_path(base, base / target["root"])
    todo = [root]
    seen = set()
    backends = []
    region_vars = set()

    def copy(path):
        checked_path(base, path)
        require(path.is_file(), f"Missing referenced file {path.name}")
        dest = projection / path.relative_to(base)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)

    while todo:
        module = todo.pop()
        if module in seen:
            continue
        seen.add(module)
        checked_path(base, module)
        files = sorted(module.glob("*.tf"))
        require(files and not list(module.glob("*.tf.json")), "Expected a plain HCL Terraform module")
        for path in files:
            checked_path(base, path)
            require(path.name != "override.tf" and not path.name.endswith("_override.tf"), "Terraform overrides need review")
            with path.open(encoding="utf-8") as stream:
                doc = hcl2.load(stream)
            require(not (set(doc) - {"terraform", "provider", "module", "resource", "data", "output",
                                     "variable", "locals", "moved", "check"}), "Unsupported Terraform top-level block")
            for block in doc.get("terraform", []):
                require(set(block) <= {"backend", "required_providers", "required_version"}, "Unsupported Terraform settings")
                for providers in block.get("required_providers", []):
                    require(set(providers) == {"aws"} and providers["aws"].get("source") in
                            {"hashicorp/aws", "registry.terraform.io/hashicorp/aws"}, "Requires the official AWS provider")
                for backend in block.get("backend", []):
                    require(module == root and set(backend) == {"s3"}, "Expected root S3 backend")
                    config = backend["s3"]
                    require(set(config) <= {"bucket", "key", "region", "encrypt", "use_lockfile"},
                            "Custom backend routing requires review")
                    for k, field in [("bucket","state_bucket"),("key","state_key"),("region","region")]:
                        require(k not in config or config[k] == target[field], f"Registered backend {k} mismatch")
                    backends.append(config)
            for provider in doc.get("provider", []):
                require(set(provider) == {"aws"} and set(provider["aws"]) <= {"region", "default_tags"},
                        "Custom AWS provider identity or endpoints require review")
                region = provider["aws"].get("region", target["region"])
                if region != target["region"]:
                    ref = re.fullmatch(r"\$\{var\.([a-zA-Z_][\w]*)\}", region)
                    require(module == root and ref, "AWS provider region must match target")
                    region_vars.add(ref.group(1))
            for block in doc.get("module", []):
                for conf in block.values():
                    source = conf.get("source", "")
                    require(source.startswith(("./","../")) and re.fullmatch(r"[\w./-]+", source), "Expected a local module")
                    child = Path(os.path.abspath(module / source))
                    todo.append(checked_path(base, child))
            for kind in ("data", "resource"):
                for block in doc.get(kind, []):
                    require(all(name.startswith("aws_") for name in block), "Only AWS resources supported")
                    for instances in block.values():
                        require(all("provisioner" not in props for props in instances.values()), "Provisioner requires review")
            copy(path)
        # Additional assets stay inside an isolated mount. Only tracked regular files are eligible.
        for asset in module.glob("*.tftpl"):
            copy(asset)
    require(len(backends) == 1, "Expected one S3 backend")
    for auto in [*root.glob("terraform.tfvars*"), *root.glob("*.auto.tfvars"), *root.glob("*.auto.tfvars.json")]:
        if auto.name in ("terraform.tfvars", "terraform.tfvars.json") or ".auto.tfvars" in auto.name:
            copy(auto)
    for name in target["var_files"]:
        copy(root / name)
    return sorted(region_vars)


def policy(target):
    key = target["state_key"]
    if target["workspace"] != "default":
        key = f"env:/{target['workspace']}/{key}"
    bucket = "arn:aws:s3:::" + target["state_bucket"]
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket","s3:GetBucketLocation"], "Resource": bucket},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket}/{key}"},
        {"Effect": "Allow", "Action": ["ec2:Describe*", "rds:Describe*", "rds:ListTagsForResource",
                                       "elasticloadbalancing:Describe*", "ecs:Describe*", "ecs:List*"],
         "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": target["region"]}}},
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
    ]}


def verify(target, projection, result_dir):
    account = subprocess.check_output(["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"], text=True).strip()
    require(account == target["account_id"], "STS identity does not match the approved account")
    args_file = projection.parent / "region-vars.json"
    var_args = [f"-var-file={name}" for name in target["var_files"]]
    # Pin the registered region for simple provider region variables.
    var_args.extend(f"-var={v}={target['region']}" for v in json.loads(args_file.read_text()))
    cmd = ["docker", "run", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
           "--tmpfs", "/tmp", "-v", f"{projection}:/source", "-w", f"/source/{target['root']}",
           "-e", "AWS_ACCESS_KEY_ID", "-e", "AWS_SECRET_ACCESS_KEY", "-e", "AWS_SESSION_TOKEN",
           "-e", f"AWS_REGION={target['region']}", "-e", "AWS_EC2_METADATA_DISABLED=true",
           "-e", f"TF_WORKSPACE={target['workspace']}", "-e", "TF_IN_AUTOMATION=true", "hashicorp/terraform:1.10.5"]

    def tf(*args):
        res = subprocess.run([*cmd, *args], capture_output=True)
        require(res.returncode == 0, f"Terraform {args[0]} failed; verify target inputs, state access and provider read permissions")
        return res.stdout

    tf("init", "-input=false", "-no-color", f"-backend-config=bucket={target['state_bucket']}",
       f"-backend-config=key={target['state_key']}", f"-backend-config=region={target['region']}")
    require(tf("workspace", "show").decode().strip() == target["workspace"], "Wrong Terraform workspace")
    state = json.loads(tf("state","pull"))
    lineage = state.get("lineage")
    require(isinstance(lineage, str) and re.fullmatch(r"[a-zA-Z0-9-]+", lineage)
            and any(x.get("mode") == "managed" and x.get("instances") for x in state.get("resources", [])),
            "Expected existing managed resources in target state")
    tf("plan", "-input=false", "-lock=false", "-no-color", *var_args, "-out=.msp-verify.tfplan")
    planned = json.loads(tf("show", "-json", ".msp-verify.tfplan"))
    actions = [x["change"]["actions"] for x in planned.get("resource_changes", []) if x.get("mode") == "managed"]
    require(any(a != ["create"] for a in actions), "Plan contains no existing managed resource; review the target identity")
    result_dir.mkdir(parents=True, exist_ok=True)
    (result_dir / "verification.json").write_text(json.dumps({"target":target, "verification_id":os.environ["MSP_VERIFICATION_ID"],
                                                            "actual_account_id":account,"state_lineage":lineage}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["inputs","prepare","verify"])
    args = parser.parse_args()
    target = inputs()
    projection = Path(os.environ["RUNNER_TEMP"]) / "msp-projection"
    if args.phase == "inputs":
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            for key in ("repo","revision","region","account_id"):
                print(f"{key}={target[key]}", file=stream)
            print("policy=" + json.dumps(policy(target)), file=stream)
        require(target["plan_role_arn"] == os.environ["MSP_APPROVED_ROLE"], "Target must use the approved plan role")
    elif args.phase == "prepare":
        source = Path("candidate").resolve()
        require(subprocess.check_output(["git","-C",str(source),"rev-parse","HEAD"],text=True).strip() == target["revision"],
                "Target checkout revision mismatch")
        region_vars = copy_config(source, projection, target)
        (projection.parent / "region-vars.json").write_text(json.dumps(region_vars))
    else:
        verify(target, projection, Path(os.environ["RUNNER_TEMP"]) / "msp-verification-result")


if __name__ == "__main__":
    main()
