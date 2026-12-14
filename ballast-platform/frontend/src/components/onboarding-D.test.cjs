const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');

function harness(file, initialStates = {}, api = {}) {
  const states = [], effects = [], timers = [];
  let index = 0;
  const react = {
    useState(value) {
      const i = index++;
      if (!(i in states)) states[i] = i in initialStates ? initialStates[i] : typeof value === 'function' ? value() : value;
      return [states[i], next => { states[i] = typeof next === 'function' ? next(states[i]) : next; }];
    },
    useId: () => 'test', useEffect: fn => effects.push(fn),
  };
  function load(filename) {
    const module = { exports: {} };
    const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
      compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    }).outputText;
    const requireStub = name => {
      if (name === 'react') return react;
      if (name === 'react/jsx-runtime') return { jsx: (type, props) => ({ type, props }), jsxs: (type, props) => ({ type, props }) };
      if (name.endsWith('ProviderRolesEditor')) return load(path.join(__dirname, 'onboarding/ProviderRolesEditor.tsx'));
      if (name.endsWith('/api')) return { api, errorMessage: String };
      if (name.endsWith('/targets')) return { engineLabel: () => 'Terraform', editableStatuses: [], isHclTarget: () => true };
      return {};
    };
    new Function('require', 'module', 'exports', 'window', 'fetch', code)(requireStub, module, module.exports,
      { setTimeout: (fn, delay) => { timers.push({ fn, delay }); return timers.length; }, clearTimeout() {} },
      async (url, options) => { api.requests.push({ url, ...JSON.parse(options.body) }); return { ok: true, json: async () => [] }; });
    return module.exports;
  }
  const exports = load(path.join(__dirname, file));
  return { render(name, props) { index = 0; effects.length = 0; return exports[name](props); }, effects, timers };
}
function field(tree, name) {
  if (!tree || typeof tree !== 'object') return;
  if (tree.props?.name === name && typeof tree.props.children === 'function') return tree.props.children({ name });
  const children = tree.props?.children;
  for (const child of Array.isArray(children) ? children.flat(Infinity) : [children]) {
    const found = field(child, name);
    if (found) return found;
  }
}
function input(tree, name) {
  const node = field(tree, name);
  if (node.type === 'input') return node.props;
  return node.props.children[0].props;
}
const account = '123456789012', next = '222222222222';
test('candidate roles follow accounts until individually edited; editing keeps absent apply role', () => {
  for (const editing of [false, true]) {
    const h = harness('onboarding/BindingForm.tsx');
    const props = { target: { account_id: account, plan_role_arn: `arn:aws:iam::${account}:role/ballast-ci-plan-readonly`,
      prefill: {} }, editing, errors: {} };
    let tree = h.render('BindingForm', props);
    assert.equal(input(tree, 'apply_role_arn').value, '');
    input(tree, 'account_id').onChange({ target: { value: next } });
    tree = h.render('BindingForm', props);
    assert.equal(input(tree, 'plan_role_arn').value, `arn:aws:iam::${next}:role/ballast-ci-plan-readonly`);
    assert.equal(input(tree, 'apply_role_arn').value, '');
    input(tree, 'plan_role_arn').onChange({ target: { value: 'custom-plan' } });
    input(tree, 'apply_role_arn').onChange({ target: { value: '' } });
    tree = h.render('BindingForm', props);
    input(tree, 'account_id').onChange({ target: { value: account } });
    tree = h.render('BindingForm', props);
    assert.equal(input(tree, 'plan_role_arn').value, 'custom-plan');
    assert.equal(input(tree, 'apply_role_arn').value, '');
  }
});
test('repository polling groups targets and backs off to 30 seconds', async () => {
  const api = { requests: [] };
  const h = harness('RepositoryPage.tsx', { 0: [
    { id: 'a', repo: 'owner/repo', status: 'verifying' }, { id: 'b', repo: 'owner/repo', status: 'verifying' },
  ] }, api);
  h.render('RepositoryPage', { config: null });
  const cleanup = h.effects[1]();
  for (const delay of [5000, 10000, 20000, 30000, 30000]) {
    const timer = h.timers.shift();
    assert.equal(timer.delay, delay);
    timer.fn();
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.equal(api.requests.length, 5);
  assert.ok(api.requests.every(r => r.url.endsWith('/refresh-repository') && r.repo === 'owner/repo'));
  cleanup();
});
test('repository labels contain no mojibake', () => {
  const source = fs.readFileSync(path.join(__dirname, 'RepositoryPage.tsx'), 'utf8');
  assert.ok(source.includes('Verify all ({repo})'));
  assert.ok(!/[\uFFFD\uFF82\u7A76]/u.test(source));
});

test('unconfirmed bucket account does not derive state roles before confirmation', () => {
  const h = harness('onboarding/BindingForm.tsx');
  const props = { target: { account_id: account, state_account_id: next, prefill: {},
    provenance: { state_account_id: { needs_input: true, references: [] } } }, editing: false, errors: {} };
  let tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'state_role_arn').value, '');
  input(tree, 'state_account_id').onChange({ target: { value: next } });
  tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'state_role_arn').value, `arn:aws:iam::${next}:role/ballast-state-reader`);
  input(tree, 'state_role_arn').onChange({ target: { value: 'custom-reader' } });
  tree = h.render('BindingForm', props);
  input(tree, 'state_account_id').onChange({ target: { value: '333333333333' } });
  tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'state_role_arn').value, 'custom-reader');
});

test('a rediscovered candidate preserves an explicitly absent apply role', () => {
  const h = harness('onboarding/BindingForm.tsx');
  const props = { target: { account_id: account, apply_role_arn: '', prefill: {} }, editing: false, errors: {} };
  let tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'apply_role_arn').value, '');
  input(tree, 'account_id').onChange({ target: { value: next } });
  tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'apply_role_arn').value, '');
});


test('PR grouping checkbox round trips explicit root and default repo', () => {
  for (const group of ['repo', 'root']) {
    const h = harness('onboarding/BindingForm.tsx');
    const props = { target: { pr_group: group, prefill: {} }, editing: false, errors: {}, onSave: value => { saved = value; } };
    let saved;
    const tree = h.render('BindingForm', props);
    assert.equal(input(tree, 'pr_group').defaultChecked, group === 'root');
    const NativeFormData = global.FormData;
    global.FormData = class { get(key) { return key === 'pr_group' && group === 'root' ? 'on' : ''; } };
    function form(node) {
      if (!node || typeof node !== "object") return;
      if (node?.type === 'form') return node;
      for (const child of [node?.props?.children].flat(Infinity)) { const found = form(child); if (found) return found; }
    }
    try { form(tree).props.onSubmit({ preventDefault() {}, currentTarget: {}, nativeEvent: {} }); }
    finally { global.FormData = NativeFormData; }
    assert.equal(saved.pr_group, group);
  }
});

function find(tree, predicate, out = []) {
  if (!tree || typeof tree !== 'object') return out;
  if (predicate(tree)) out.push(tree);
  const children = tree.props?.children;
  for (const child of Array.isArray(children) ? children.flat(Infinity) : [children]) find(child, predicate, out);
  return out;
}
function text(tree) {
  if (typeof tree === 'string' || typeof tree === 'number') return String(tree);
  if (!tree || typeof tree !== 'object') return '';
  const children = tree.props?.children;
  return (Array.isArray(children) ? children.flat(Infinity) : [children]).map(text).join('');
}
const inferred = `arn:aws:iam::${account}:role/deploy`;

test('an apply role inferred from the repository is prefilled but needs an explicit confirmation', () => {
  const h = harness('onboarding/BindingForm.tsx');
  let saved;
  const props = { target: { id: 't', status: 'needs_input', account_id: account, prefill: {},
    apply_role_suggestion: { value: inferred, source: '.github/workflows/deploy.yml:12', references: [] } },
  editing: false, errors: {}, onSave: value => { saved = value; } };
  const tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'apply_role_arn').value, inferred);
  const notes = find(tree, node => node.props?.suggestion);
  assert.equal(notes.length, 1);
  assert.equal(notes[0].props.inferred, true);
  const NativeFormData = global.FormData;
  global.FormData = class { get(key) { return key === 'apply_role_confirmed' ? 'on' : key === 'apply_role_arn' ? inferred : ''; } };
  try { find(tree, node => node.type === 'form')[0].props.onSubmit({ preventDefault() {}, currentTarget: {}, nativeEvent: {} }); }
  finally { global.FormData = NativeFormData; }
  assert.equal(saved.apply_role_confirmed, true);
  assert.equal(saved.apply_role_arn, inferred);
});

test('an apply role the engineer types is not treated as inferred', () => {
  const h = harness('onboarding/BindingForm.tsx');
  const props = { target: { id: 't', status: 'needs_input', account_id: account, prefill: {},
    apply_role_suggestion: { value: inferred, source: 'deploy.yml', references: [] } }, editing: false, errors: {} };
  let tree = h.render('BindingForm', props);
  input(tree, 'apply_role_arn').onChange({ target: { value: `arn:aws:iam::${account}:role/other` } });
  tree = h.render('BindingForm', props);
  assert.equal(find(tree, node => node.props?.suggestion)[0].props.inferred, false);
});

test('editing a binding never prefills an apply role from the suggestion', () => {
  const h = harness('onboarding/BindingForm.tsx');
  const props = { target: { id: 't', status: 'approved', account_id: account, apply_role_arn: '', prefill: {},
    apply_role_suggestion: { value: inferred, source: 'deploy.yml', references: [] } }, editing: true, errors: {} };
  assert.equal(input(h.render('BindingForm', props), 'apply_role_arn').value, '');
});

test('the passphrase parameter path is shown for the repository', () => {
  const h = harness('onboarding/BindingForm.tsx');
  const props = { target: { id: 't', status: 'needs_input', engine: 'opentofu', prefill: {},
    passphrase_path_prefix: '/ballast/iac-secrets/acme/infra/' }, editing: false, errors: {} };
  const tree = h.render('BindingForm', props);
  assert.equal(input(tree, 'encryption_passphrase_secret_ref').placeholder, '/ballast/iac-secrets/acme/infra/<name>');
  assert.equal(find(field(tree, 'encryption_passphrase_secret_ref'), node => node.props?.prefix === '/ballast/iac-secrets/acme/infra/').length, 1);
});

test('a checklist step shows what Ballast did, the one action left and its retry', () => {
  const h = harness('onboarding/OnboardingChecklist.tsx');
  const retries = [];
  const step = { id: 'variables_set', title: 'Repository variables', status: 'action_needed',
    automatic: ['AWS_CI_PLAN_ROLE_ARN = arn:aws:iam::1:role/x'], action: 'Make BALLAST_APPROVED_PLAN_ROLES match.',
    detail: 'Ballast never overwrites a value it did not set.', retry: { id: 'set_variables', label: 'Set variables' }, items: [] };
  const tree = h.render('ChecklistStepView', { step, busy: false, onRetry: value => retries.push(value) });
  const words = text(tree);
  assert.match(words, /Ballast did: AWS_CI_PLAN_ROLE_ARN = /);
  assert.match(words, /Your action: Make BALLAST_APPROVED_PLAN_ROLES match\./);
  const [button] = find(tree, node => node.type === 'button');
  assert.equal(button.props.disabled, false);
  button.props.onClick();
  assert.deepEqual(retries, [{ id: 'set_variables', label: 'Set variables' }]);
});

test('a finished checklist step asks nothing of the engineer', () => {
  const h = harness('onboarding/OnboardingChecklist.tsx');
  const step = { id: 'verify', title: 'Verify', status: 'done', automatic: ['Verified.'], action: 'Run Verify.', detail: '', retry: null, items: [] };
  const tree = h.render('ChecklistStepView', { step, busy: false, onRetry() {} });
  assert.ok(!text(tree).includes('Your action'));
  assert.equal(find(tree, node => node.type === 'button').length, 0);
});
