"""CloudFormation drift, change-set preview, and review-bound execution."""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from ballast_policy.changeset import AttrChange, ChangeSet, Completeness, DriftEntry, ResourceChange, StateSnapshot
from ballast_policy.redact import SENSITIVE_KEY_RE
from ballast_policy.resource_types import to_canonical_type
from ballast_policy.risk import is_self_tamper_resource

from ._cfn_inputs import READ_ACTIONS, RESOURCE_TYPE, StackInputs, asset_inputs, load_template, match
from ._cfn_inputs import partition_for, read_file, resources, template_errors, transforms
from .base import ApplyResult, PreviewResult, ReviewedArtifact

STABLE = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE"}


def _serialize(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Unsupported CloudFormation value type {type(value).__name__}")


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), default=_serialize)
    return hashlib.sha256(data.encode()).hexdigest()


def _now():
    return datetime.now(timezone.utc).isoformat()


def _serial(stack):
    value = stack.get("LastUpdatedTime") or stack["CreationTime"]
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _pointer(path):
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("CloudFormation returned an invalid property pointer")
    return tuple(p.replace("~1", "/").replace("~0", "~") for p in path[1:].split("/"))


def _value(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            pass
    return value


def _context(raw):
    value = _value(raw)
    return value.get("Properties", value) if isinstance(value, dict) else None


def _lookup(value, path):
    for part in path:
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _ignored(data, before=None, after=None):
    items = (data.get("ResourceDriftIgnoredProperties") or []) + (data.get("ResourceDriftIgnoredAttributes") or [])
    out = []
    for item in items:
        if not isinstance(item, dict):
            out.append(str(item))
            continue
        raw_path = item.get("Path", item.get("Attribute", "<unknown>"))
        if (
            item.get("Reason") == "WRITE_ONLY_PROPERTY"
            and isinstance(raw_path, str)
            and raw_path.startswith("/")
            and isinstance(before, dict)
            and isinstance(after, dict)
        ):
            segs = _pointer(raw_path)
            if segs and segs[0] == "Properties":
                segs = segs[1:]
            if segs and _lookup(before, segs) == _lookup(after, segs):
                continue
        out.append(str(raw_path))
    return tuple(out)


def _sensitive(path):
    return any(SENSITIVE_KEY_RE.search(part) or part in {
        "UserData", "InlineCode", "ZipFile", "Variables", "Environment", "EnvironmentVariables",
    } for part in path)


def _no_echo(template):
    return any(isinstance(p, dict) and p.get("NoEcho") is True
               for p in template.get("Parameters", {}).values())


def _property_diffs(before, after, path=()):
    if before == after:
        return
    if path:
        yield AttrChange(path, before, after, sensitive=_sensitive(path))
    if isinstance(before, dict) or isinstance(after, dict):
        old = before if isinstance(before, dict) else {}
        new = after if isinstance(after, dict) else {}
        for key in sorted(old.keys() | new.keys()):
            yield from _property_diffs(old.get(key), new.get(key), (*path, key))
    elif isinstance(before, list) or isinstance(after, list):
        old = before if isinstance(before, list) else []
        new = after if isinstance(after, list) else []
        for i in range(max(len(old), len(new))):
            yield from _property_diffs(
                old[i] if i < len(old) else None, new[i] if i < len(new) else None, (*path, str(i)),
            )


def _check_restore_scope(evidence, addresses):
    entries = evidence.drift_entries
    if not evidence.completeness.complete or any(e.kind == "not_checked" or e.ignored_properties for e in entries):
        raise ValueError("CloudFormation restore requires full drift coverage with no ignored properties")
    if not entries or len(set(addresses)) != len(addresses) or set(addresses) != {e.address for e in entries}:
        raise ValueError("CloudFormation restore requires selection of every drifted resource in the stack")


class CloudFormationAdapter(StackInputs):
    def _prepare_template(self, unit, ctx, projection):
        return load_template(read_file(ctx.repo_dir, unit.engine_config["template_path"])), {}

    def _parameters(self, unit, ctx):
        values = {}
        for path in unit.engine_config["parameter_files"]:
            try:
                entries = json.loads(read_file(ctx.repo_dir, path))
            except json.JSONDecodeError as exc:
                raise ValueError("CloudFormation parameter file must be JSON") from exc
            if not isinstance(entries, list):
                raise ValueError("Parameter file must use a CloudFormation ParameterKey/ParameterValue array")
            for entry in entries:
                if (not isinstance(entry, dict) or entry.keys() != {"ParameterKey", "ParameterValue"} or
                        not isinstance(entry["ParameterValue"], str)):
                    raise ValueError("Invalid CloudFormation parameter entry")
                key = match(entry["ParameterKey"], r"[A-Za-z0-9]+", "ParameterKey")
                if key in values:
                    raise ValueError("Duplicate CloudFormation parameter override")
                values[key] = entry["ParameterValue"]
        return values

    def prepare(self, unit, revision, ctx):
        if ctx.aws_credentials_active:
            raise ValueError("CloudFormation preparation must run before AWS credentials are active")
        projection = Path(ctx.metadata.get("projection", ctx.work_dir / "ballast-projection"))
        projection.mkdir(parents=True, exist_ok=False)
        template, extra = self._prepare_template(unit, ctx, projection)
        notices = [*self._template_warnings(unit, template), *extra.get("assembly_warnings", [])]
        asset_inputs(template)
        (projection / "stack-input.json").write_text(json.dumps({
            "template": template, "parameters": self._parameters(unit, ctx), "warnings": notices, **extra,
        }, allow_nan=False), encoding="utf-8")
        return {"projection": str(projection), "resource_types": sorted({r["Type"] for r in resources(template).values()}),
                "warnings": notices}

    def _template_warnings(self, unit, template):
        return [message for _, message in template_errors(template, unit.engine_config["nested_stacks"])]

    def preview_warnings(self, before, after):
        warnings = []
        if before.get("Outputs", {}) != after.get("Outputs", {}):
            warnings.append("CloudFormation stack outputs changed.")
        if transforms(before) != transforms(after):
            warnings.append("CloudFormation transforms changed.")
        old, new = resources(before), resources(after)
        for address in sorted(old.keys() | new.keys()):
            previous, candidate = old.get(address, {}), new.get(address, {})
            if previous == candidate:
                continue
            if {previous.get("Type"), candidate.get("Type")} & {"AWS::CloudFormation::Stack", "AWS::Serverless::Application"}:
                warnings.append(f"CloudFormation nested stack reference changed at {address}.")
            if previous.get("DeletionPolicy") == "Retain" and candidate.get("DeletionPolicy") != "Retain":
                warnings.append(f"CloudFormation Retain policy removed at {address}.")
        return warnings

    def _prepared(self, ctx, *, baseline=False):
        projection = (ctx.metadata["baseline_projection"] if baseline else
                      ctx.metadata.get("projection", ctx.work_dir / "ballast-projection"))
        return json.loads(read_file(Path(projection), "stack-input.json", 1_048_576))

    def session_policy(self, unit, phase, *, state_resource_types=None):
        stack = unit.identity.state_id
        stmts = [
            {"Effect": "Allow", "Action": [
                "cloudformation:DescribeStacks", "cloudformation:GetTemplate", "cloudformation:ListStackResources",
                "cloudformation:DetectStackDrift", "cloudformation:DetectStackResourceDrift",
                "cloudformation:DescribeStackResourceDrifts",
            ], "Resource": stack},
            # The polling API does not support resource-level IAM permissions.
            {"Effect": "Allow", "Action": "cloudformation:DescribeStackDriftDetectionStatus", "Resource": "*"},
        ]
        if phase in {"preview", "apply"}:
            stmts.append({"Effect": "Allow", "Action": ["cloudformation:DescribeChangeSet"], "Resource": stack})
            change_prefix = "ballast-restore-*" if phase == "apply" else "ballast-*"
            actions = (
                ["cloudformation:CreateChangeSet", "cloudformation:DeleteChangeSet"]
                if phase == "preview"
                else ["cloudformation:ExecuteChangeSet"]
            )
            stmts.append({"Effect": "Allow", "Action": actions, "Resource": stack, "Condition": {
                # Callers use the immutable ARN after CreateChangeSet. IAM can
                # receive either the name or ARN in this request condition.
                "StringLike": {"cloudformation:ChangeSetName": [change_prefix,
                    stack.split(":stack/", 1)[0] + ":changeSet/" + change_prefix + "/*"]},
            }})
        if phase == "preview":
            region = unit.identity.region
            partition = partition_for(region)
            names = ["LanguageExtensions"] + (["Serverless-2016-10-31"] if self.engine == "sam" else [])
            stmts.append({"Effect": "Allow", "Action": "cloudformation:CreateChangeSet", "Resource": [
                f"arn:{partition}:cloudformation:{region}:aws:transform/{name}" for name in names
            ]})
        kinds = set(unit.engine_config["resource_types"]) | (state_resource_types or set())
        reads = sorted({action for kind in kinds for action in READ_ACTIONS.get(kind, ())})
        if reads:
            stmts.append({"Effect": "Allow", "Action": reads, "Resource": "*"})
        deny = ["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DeleteStack",
                "cloudformation:RollbackStack", "cloudformation:SetStackPolicy", "iam:PassRole"]
        if phase != "apply":
            deny.append("cloudformation:ExecuteChangeSet")
        stmts.append({"Effect": "Deny", "Action": deny, "Resource": "*"})
        return {"Version": "2012-10-17", "Statement": stmts}

    def _client(self, unit, ctx):
        if not ctx.aws_credentials_active:
            raise ValueError("CloudFormation execution requires active AWS credentials")
        if "cloudformation_client" in ctx.metadata:
            return ctx.metadata["cloudformation_client"]
        import boto3
        from botocore.config import Config

        return boto3.client("cloudformation", region_name=unit.identity.region,
                            config=Config(connect_timeout=5, read_timeout=15, retries={"total_max_attempts": 2}))

    def _stack(self, client, unit):
        target = unit.engine_config["stack_arn"] or unit.identity.workspace
        stacks = client.describe_stacks(StackName=target)["Stacks"]
        if len(stacks) != 1:
            raise ValueError("CloudFormation binding did not resolve to exactly one stack")
        stack = stacks[0]
        bound = unit.identity.state_id
        arn = stack["StackId"]
        valid = re.fullmatch(re.escape(bound[:-1]) + r"[A-Za-z0-9-]+", arn) if bound.endswith("*") else arn == bound
        if not valid or stack.get("StackName") != unit.identity.workspace:
            raise ValueError("CloudFormation stack identity differs from the binding")
        if stack.get("RoleARN") != unit.engine_config.get("stack_role_arn"):
            raise ValueError("Bind the deployed CloudFormation service role before using this stack")
        return stack

    def _snapshot(self, client, unit, commit):
        stack = self._stack(client, unit)
        if stack["StackStatus"] not in STABLE:
            raise ValueError("CloudFormation stack must be in a stable deployed status")
        template = load_template(client.get_template(StackName=stack["StackId"], TemplateStage="Original")["TemplateBody"])
        params = sorted(stack.get("Parameters", []), key=lambda p: p["ParameterKey"])
        snapshot = StateSnapshot(commit, stack["StackId"], _serial(stack),
                                 digest({"template": template, "parameters": params, "status": stack["StackStatus"],
                                         "role": stack.get("RoleARN")}))
        return stack, template, snapshot

    def _assert_state(self, client, unit, expected):
        stack, _, state = self._snapshot(client, unit, expected.commit_sha)
        if state != expected:
            raise ValueError("CloudFormation stack state changed since review")
        return stack

    def verify_onboarding(self, unit, ctx):
        client = self._client(unit, ctx)
        stack, _, snapshot = self._snapshot(client, unit, unit.revision)
        self._inventory(client, unit, stack["StackId"], self._deadline(ctx))
        self._prepared(ctx)
        self._assert_state(client, unit, snapshot)
        return snapshot

    @staticmethod
    def _deadline(ctx):
        return time.monotonic() + ctx.timeout_seconds

    @staticmethod
    def _check_deadline(deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError("CloudFormation operation exceeded its deadline")

    def _pages(self, method, deadline, **kwargs):
        seen = set()
        while True:
            self._check_deadline(deadline)
            response = method(**kwargs)
            yield response
            token = response.get("NextToken")
            if not token:
                return
            if token in seen:
                raise RuntimeError("CloudFormation returned a repeated pagination token")
            seen.add(token)
            kwargs["NextToken"] = token

    def _poll(self, method, status_key, pending, deadline, **kwargs):
        while True:
            self._check_deadline(deadline)
            response = method(**kwargs)
            if response[status_key] not in pending:
                return response
            time.sleep(min(2, max(0, deadline - time.monotonic())))

    def _inventory(self, client, unit, stack_id, deadline):
        inventory = {
            r["LogicalResourceId"]: r
            for page in self._pages(client.list_stack_resources, deadline, StackName=stack_id)
            for r in page["StackResourceSummaries"] if r.get("ResourceStatus") != "DELETE_COMPLETE"
        }
        return inventory

    def _templates_match(self, expected, deployed):
        return expected == deployed

    def drift(self, unit, ctx):
        client = self._client(unit, ctx)
        stack, template, snapshot = self._snapshot(client, unit, ctx.metadata.get("commit_sha", unit.revision))
        prepared = self._prepared(ctx)
        cs = self._detect_drift(client, unit, stack, snapshot, self._deadline(ctx), template)
        self._assert_state(client, unit, snapshot)
        return replace(cs, engine_metadata={"git_template_diverged": not self._templates_match(prepared["template"], template)})

    def _detect_drift(self, client, unit, stack, snapshot, deadline, template):
        stack_id = stack["StackId"]
        inventory = self._inventory(client, unit, stack_id, deadline)
        detection_id = client.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
        status = self._poll(client.describe_stack_drift_detection_status, "DetectionStatus", {"DETECTION_IN_PROGRESS"},
                            deadline, StackDriftDetectionId=detection_id)
        if status["DetectionStatus"] != "DETECTION_COMPLETE" or status.get("StackId") != stack_id:
            raise RuntimeError("CloudFormation stack drift detection failed")
        drift = {}
        for page in self._pages(client.describe_stack_resource_drifts, deadline, StackName=stack_id):
            for entry in page["StackResourceDrifts"]:
                address = entry["LogicalResourceId"]
                if address in drift:
                    raise RuntimeError("CloudFormation returned duplicate drift resources")
                drift[address] = entry

        if drift.keys() - inventory.keys():
            raise RuntimeError("CloudFormation drift contains resources absent from the stack inventory")

        entries = []
        unchecked = []
        for address, resource in sorted(inventory.items()):
            observed = drift.get(address, {})
            kind = resource["ResourceType"]
            native = resource.get("PhysicalResourceId")
            current = observed.get("StackResourceDriftStatus")
            start = status.get("Timestamp")
            if (observed.get("StackId") != stack_id or observed.get("ResourceType") != kind or
                observed.get("PhysicalResourceId") != native or kind == "AWS::CloudFormation::Stack" or
                (start and (not observed.get("Timestamp") or observed["Timestamp"] < start)) or
                current not in {"IN_SYNC", "MODIFIED", "DELETED"}):
                current = "NOT_CHECKED"
            ignored = _ignored(observed)
            if current == "IN_SYNC" and not ignored:
                continue
            differences = ()
            if current == "MODIFIED":
                differences = tuple(
                    AttrChange(path, _value(d.get("ExpectedValue")), _value(d.get("ActualValue")),
                               sensitive=_no_echo(template) or _sensitive(path))
                    for d in observed.get("PropertyDifferences", [])
                    for path in (_pointer(d["PropertyPath"]),)
                )
            if current == "IN_SYNC" or (current == "MODIFIED" and not differences):
                current = "NOT_CHECKED"
            if current == "NOT_CHECKED":
                unchecked.append(address)
            entries.append(DriftEntry(
                address, kind, to_canonical_type(kind, self.engine), address, None,
                {"NOT_CHECKED": "not_checked", "MODIFIED": "modified", "DELETED": "deleted"}[current],
                native, differences, ignored_properties=ignored,
                sensitive_digest=digest([d.to_dict() for d in differences if d.sensitive])
                if any(d.sensitive for d in differences) else None,
            ))
        observed_count = sum(e.kind in {"modified", "deleted"} for e in entries)
        if not unchecked and (status.get("DriftedStackResourceCount", observed_count) != observed_count or
                              status.get("StackDriftStatus") != ("DRIFTED" if observed_count else "IN_SYNC")):
            raise RuntimeError("CloudFormation drift status does not match the resource inventory")
        return ChangeSet(replace(unit.identity, state_id=stack_id), snapshot, "drift", _now(),
                         Completeness(not unchecked, False, False, unchecked_resources=tuple(unchecked)),
                         drift_entries=tuple(entries))

    def _description(self, client, stack_id, change_id, deadline):
        kwargs = {"StackName": stack_id, "ChangeSetName": change_id}
        if not hasattr(client, "meta") or "IncludePropertyValues" in (
            client.meta.service_model.operation_model("DescribeChangeSet").input_shape.members
        ):
            kwargs["IncludePropertyValues"] = True
        response = self._poll(client.describe_change_set, "Status", {"CREATE_PENDING", "CREATE_IN_PROGRESS"},
                              deadline, **kwargs)
        pages = [response]
        if response.get("NextToken"):
            pages.extend(self._pages(client.describe_change_set, deadline, NextToken=response["NextToken"], **kwargs))
        if any(p.get("ChangeSetId") != change_id or p.get("StackId") != stack_id for p in pages):
            raise ValueError("CloudFormation change set identity mismatch")
        return [{k: v for k, v in p.items() if k not in {"ResponseMetadata", "NextToken"}} for p in pages]

    def _normalize(self, unit, snapshot, descriptions, evidence, *, restore, no_echo=False):
        first = descriptions[0]
        changes = [change for page in descriptions for change in page.get("Changes", [])]
        valid = all(p["Status"] == "CREATE_COMPLETE" and p.get("ExecutionStatus") == "AVAILABLE" for p in descriptions)
        empty_update = (not restore and not changes and first["Status"] == "FAILED" and
                        first.get("StatusReason") in {
                            "The submitted information didn't contain changes. Submit different information to create a change set.",
                            "No updates are to be performed.",
                        })
        planned = []
        errors = []
        addresses = set()
        for change in changes:
            data = change.get("ResourceChange", {})
            action = data.get("Action")
            address = data.get("LogicalResourceId")
            kind = data.get("ResourceType")
            replacement = data.get("Replacement")
            if not address or not kind or address in addresses or action not in {"Add", "Modify", "Remove", "Import"}:
                errors.append("Unsupported or duplicate CloudFormation resource change")
                continue
            addresses.add(address)
            mapped = {"Add": "create", "Modify": "update", "Remove": "delete", "Import": "import"}[action]
            mapped = "replace" if replacement == "True" else mapped
            if action == "Remove" and data.get("PolicyAction") in {"Retain", "ReplaceAndRetain"}:
                mapped = "forget"
            before = _context(data.get("BeforeContext"))
            after = _context(data.get("AfterContext"))
            if (replacement not in {None, "True", "False", "Conditional"} or
                (action == "Modify" and replacement is None) or replacement == "Conditional" or
                _ignored(data, before, after) or
                kind in {"AWS::CloudFormation::Stack", "AWS::CloudFormation::CustomResource"} or
                not re.fullmatch(RESOURCE_TYPE, kind) or
                data.get("ResourceDriftStatus") in {"NOT_CHECKED", "UNKNOWN", "UNSUPPORTED"}):
                errors.append(f"Unreviewable CloudFormation change: {address}")
            differences = []
            sync_count = 0
            for detail in data.get("Details", []):
                target = detail.get("Target", {})
                path = _pointer(target["Path"]) if target.get("Path") else (target.get("Name") or target.get("Attribute"),)
                if path and path[0] == "Properties":
                    path = path[1:]
                if not path or not all(path) or detail.get("Evaluation") == "Dynamic":
                    errors.append(f"Unresolved CloudFormation property: {address}")
                    continue
                operation = target.get("AttributeChangeType")
                old = _value(target["BeforeValue"]) if "BeforeValue" in target else _lookup(before, path)
                new = _value(target["AfterValue"]) if "AfterValue" in target else _lookup(after, path)
                unknown = (old is None and operation != "Add" or new is None and operation != "Remove")
                if unknown or (restore and target.get("BeforeValueFrom") != "ACTUAL_STATE"):
                    errors.append(f"CloudFormation omitted reviewable live property values: {address}")
                if operation == "SyncWithActual" and old == new:
                    sync_count += 1
                    continue
                differences.append(AttrChange(path, old, new, sensitive=no_echo or _sensitive(path),
                                              unknown_after=unknown,
                                              causes_replacement=target.get("RequiresRecreation") == "Always"))
            synced = (action == "Modify" and replacement == "False" and not restore and
                      sync_count and sync_count == len(data["Details"]) and before is not None and before == after)
            if action == "Modify" and not differences and not synced:
                errors.append(f"Missing property detail for CloudFormation update: {address}")
            if not synced:
                # Include complete property context when available so parent-list
                # changes and creates still expose nested security-sensitive fields.
                known = {d.path_segments for d in differences}
                differences.extend(replace(d, sensitive=no_echo or d.sensitive)
                                   for d in _property_diffs(before, after) if d.path_segments not in known)
            if (action == "Add" and after is None) or (action == "Remove" and before is None):
                errors.append(f"Missing resource context for CloudFormation change: {address}")
            native = data.get("PhysicalResourceId")
            name = next((props[key] for props in (after, before) if isinstance(props, dict)
                         for key in ("RoleName", "BucketName", "PolicyName", "ManagedPolicyName")
                         if isinstance(props.get(key), str)), native or address)
            before_paths = tuple((key,) for key in (before or {}) if no_echo or _sensitive((key,)))
            after_paths = tuple((key,) for key in (after or {}) if no_echo or _sensitive((key,)))
            change = ResourceChange(
                address, kind, to_canonical_type(kind, self.engine), name, (mapped,),
                provider_native_id=native, replacement_certainty={"True": "always", "Conditional": "conditional"}.get(replacement, "none"),
                importing_unknown=action == "Import", before=before, after=after, attr_diffs=tuple(differences),
                before_sensitive_paths=before_paths, after_sensitive_paths=after_paths,
            )
            markers = tuple(marker for role in (unit.plan_role_arn, unit.apply_role_arn,
                                                unit.engine_config.get("stack_role_arn"))
                            if role for marker in (role, role.rsplit("/", 1)[-1]))
            if is_self_tamper_resource(change, protected_markers=markers) or (
                kind.startswith(("AWS::IAM::", "AWS::S3::Bucket")) and
                (native or "").rsplit("/", 1)[-1].lower() in {m.lower() for m in markers}
            ):
                errors.append(f"CloudFormation change would modify Ballast controls: {address}")
            planned.append(replace(change, actions=("no-op",)) if synced else change)
        if not (valid or empty_update):
            errors.append("CloudFormation change set did not complete successfully")
        if restore:
            drifted = {e.address: e for e in evidence.drift_entries}
            if addresses != drifted.keys():
                errors.append("Restore must address every drifted resource in the stack")
            for change in planned:
                entry = drifted.get(change.address)
                if not entry or entry.resource_type != change.resource_type:
                    errors.append(f"Restore resource differs from the drift scan: {change.address}")
                    continue
                if entry.kind == "deleted" and change.is_create:
                    continue
                if not change.is_update or entry.provider_native_id != change.provider_native_id:
                    errors.append(f"Restore must update the existing resource without replacement: {change.address}")
                    continue
                for attr in entry.changes:
                    # Some property-level change details describe an entire parent object.
                    matches = any(
                        diff.path_segments == attr.path_segments and diff.before == attr.after and diff.after == attr.before
                        for diff in change.attr_diffs
                    )
                    if not matches and (_lookup(change.before, attr.path_segments) != attr.after or
                                        _lookup(change.after, attr.path_segments) != attr.before):
                        errors.append(f"Change set does not revert all observed drift at {change.address}")
        complete = not errors and evidence.completeness.complete
        return ChangeSet(
            replace(unit.identity, state_id=snapshot.lineage), snapshot, "restore_plan" if restore else "preview",
            _now(), Completeness(complete, valid and complete, bool(errors),
                                 unchecked_resources=evidence.completeness.unchecked_resources,
                                 error_messages=tuple(dict.fromkeys(errors))),
            resource_changes=tuple(planned), drift_entries=evidence.drift_entries,
        )

    def _change_set(self, client, unit, prepared, deployed, stack, snapshot, evidence, *, restore, deadline):
        stack_id = stack["StackId"]
        template = prepared["template"]
        if asset_inputs(template) != asset_inputs(deployed):
            raise ValueError("CloudFormation assets changed and must be published outside Ballast")
        previous = {p["ParameterKey"]: p for p in stack.get("Parameters", [])}
        overrides = prepared["parameters"]
        definitions = template.get("Parameters", {})
        if overrides.keys() - definitions.keys():
            raise ValueError("An override references an undeclared CloudFormation parameter")
        params = []
        for key in sorted(definitions):
            if key in overrides and not restore:
                params.append({"ParameterKey": key, "ParameterValue": overrides[key]})
            elif key in previous:
                params.append({"ParameterKey": key, "UsePreviousValue": True})
        if restore and (not self._templates_match(template, deployed) or any(
                previous.get(k, {}).get("ParameterValue") != v for k, v in overrides.items())):
            raise ValueError("Restore requires the exact deployed CloudFormation template and parameters")
        body = json.dumps(template, allow_nan=False, separators=(",", ":"))
        if not restore and len(body.encode()) > 51_200:
            raise ValueError("CloudFormation preview requires a template within the inline size limit")
        name = f"ballast-{'restore' if restore else 'preview'}-{uuid4().hex}"
        kwargs = {"StackName": stack_id, "ChangeSetName": name, "ClientToken": name,
                  "ChangeSetType": "UPDATE", "Parameters": params,
                  "Capabilities": unit.engine_config["capabilities"], "IncludeNestedStacks": False}
        if restore or unit.engine_config.get("drift_revert_enabled", True):
            kwargs["DeploymentMode"] = "REVERT_DRIFT"
        if restore and deployed.get("Transform"):
            # UsePreviousTemplate can promote SAM's expanded template to Original
            # after REVERT_DRIFT. Preserve the exact deployed source, including its
            # Transform, so subsequent restores can still prove source equality.
            original_body = json.dumps(deployed, allow_nan=False, separators=(",", ":"))
            if len(original_body.encode()) > 51_200:
                raise ValueError("Transformed stack restore requires an original template within the inline size limit")
            kwargs["TemplateBody"] = original_body
        elif restore:
            kwargs["UsePreviousTemplate"] = True
        else:
            kwargs["TemplateBody"] = body
        change_id = client.create_change_set(**kwargs)["Id"]
        retain = False
        failed = False
        try:
            descriptions = self._description(client, stack_id, change_id, deadline)
            cs = self._normalize(unit, snapshot, descriptions, evidence, restore=restore,
                                 no_echo=_no_echo(deployed) or _no_echo(template))
            artifact = None
            if restore and cs.completeness.complete and cs.completeness.applyable:
                artifact = ReviewedArtifact(
                    self.engine, "cfn_changeset_arn", cs.unit, snapshot, cs.signature(), digest(descriptions),
                    remote_ref=change_id, expires_at=(datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                    metadata={"targets": sorted(r.address for r in cs.resource_changes),
                              "drift_signature": evidence.signature()},
                )
                retain = True
            return cs, artifact
        except Exception:
            failed = True
            raise
        finally:
            if not retain:
                try:
                    client.delete_change_set(StackName=stack_id, ChangeSetName=change_id)
                except Exception:
                    if not failed:
                        raise

    def discard_review(self, unit, artifact, ctx):
        self._client(unit, ctx).delete_change_set(StackName=artifact.state.lineage, ChangeSetName=artifact.remote_ref)

    def preview(self, unit, revision, ctx):
        client = self._client(unit, ctx)
        deadline = self._deadline(ctx)
        restore = revision.mode == "restore"
        stack, template, snapshot = self._snapshot(client, unit, revision.commit_sha)
        for field in ("lineage", "serial"):
            expected = ctx.metadata.get(f"expected_{field}")
            if expected is not None and str(getattr(snapshot, field)) != str(expected):
                raise ValueError(f"Reviewed CloudFormation stack {field} changed. Sync a fresh scan.")
        evidence = self._detect_drift(client, unit, stack, snapshot, deadline, template)
        if restore:
            if not unit.apply_role_arn or not unit.engine_config.get("stack_role_arn"):
                raise ValueError("CloudFormation restore requires apply and deployed service role bindings")
            if not unit.engine_config.get("drift_revert_enabled", True):
                raise ValueError("CloudFormation restore is disabled for this binding")
            _check_restore_scope(evidence, revision.target_addresses)
        baseline = None
        if revision.baseline_commit_sha:
            baseline, _ = self._change_set(
                client, unit, self._prepared(ctx, baseline=True), template, stack,
                replace(snapshot, commit_sha=revision.baseline_commit_sha), evidence, restore=False, deadline=deadline,
            )
        self._assert_state(client, unit, snapshot)
        changes, artifact = self._change_set(client, unit, self._prepared(ctx), template, stack, snapshot, evidence,
                                             restore=restore, deadline=deadline)
        try:
            self._assert_state(client, unit, snapshot)
        except Exception:
            if artifact:
                self.discard_review(unit, artifact, ctx)
            raise
        return PreviewResult(changes, artifact, baseline)

    def apply_reviewed(self, unit, artifact, ctx):
        client = self._client(unit, ctx)
        stack_id = artifact.state.lineage
        prefix = unit.identity.state_id.rsplit(":stack/", 1)[0]
        if (artifact.engine != self.engine or artifact.artifact_kind != "cfn_changeset_arn" or not stack_id or
            artifact.unit.signature_dict() != replace(unit.identity, state_id=stack_id).signature_dict() or
            not re.fullmatch(re.escape(prefix) + r":changeSet/ballast-restore-[a-z0-9-]+/[A-Za-z0-9-]+", artifact.remote_ref or "") or
            not artifact.expires_at or datetime.fromisoformat(artifact.expires_at) <= datetime.now(timezone.utc) or
            not artifact.state.commit_sha or ctx.metadata.get("commit_sha") != artifact.state.commit_sha):
            raise ValueError("Invalid or expired CloudFormation reviewed artifact")
        deadline = self._deadline(ctx)
        stack, template, state = self._snapshot(client, unit, artifact.state.commit_sha)
        if state != artifact.state:
            raise ValueError("CloudFormation stack state changed since review")
        descriptions = self._description(client, stack_id, artifact.remote_ref, deadline)
        if digest(descriptions) != artifact.artifact_digest:
            raise ValueError("CloudFormation change set description changed after review")
        evidence = self._detect_drift(client, unit, stack, artifact.state, deadline, template)
        targets = tuple(artifact.metadata["targets"])
        _check_restore_scope(evidence, targets)
        if evidence.signature() != artifact.metadata["drift_signature"]:
            raise ValueError("Live CloudFormation drift changed after review")
        cs = self._normalize(unit, artifact.state, descriptions, evidence, restore=True, no_echo=_no_echo(template))
        if not cs.completeness.applyable or cs.signature() != artifact.changeset_signature:
            raise ValueError("CloudFormation change set no longer matches the reviewed operations")
        self._assert_state(client, unit, artifact.state)
        client.execute_change_set(StackName=stack_id, ChangeSetName=artifact.remote_ref,
                                  ClientRequestToken="ballast-" + artifact.artifact_digest[:48])
        while True:
            self._check_deadline(deadline)
            stack = self._stack(client, unit)
            status = stack["StackStatus"]
            serial_advanced = _serial(stack) != artifact.state.serial
            if status == "UPDATE_COMPLETE" and serial_advanced:
                break
            if not status.endswith("_IN_PROGRESS") and (status not in STABLE or serial_advanced):
                raise RuntimeError(f"CloudFormation restore ended in {status}")
            time.sleep(min(2, max(0, deadline - time.monotonic())))
        _, _, post = self._snapshot(client, unit, artifact.state.commit_sha)
        return ApplyResult(True, post, targets, artifact.remote_ref)

    def verify(self, unit, expected_addresses, pre_state, ctx):
        client = self._client(unit, ctx)
        stack, template, snapshot = self._snapshot(client, unit, pre_state.commit_sha)
        if snapshot.lineage != pre_state.lineage:
            raise ValueError("CloudFormation verification found a different stack")
        deadline = self._deadline(ctx)
        cs = self._detect_drift(client, unit, stack, snapshot, deadline, template)
        missing = set(expected_addresses) - self._inventory(client, unit, stack["StackId"], deadline).keys()
        self._assert_state(client, unit, snapshot)
        completeness = replace(cs.completeness, complete=False, unchecked_resources=tuple(sorted(
            set(cs.completeness.unchecked_resources) | missing
        ))) if missing else cs.completeness
        return replace(cs, mode="verify", completeness=completeness)
