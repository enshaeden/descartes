"use strict";

const filter = document.querySelector("[data-filter]");
filter?.addEventListener("input", () => {
  for (const row of document.querySelectorAll(".directory .entry")) {
    row.hidden = !row.textContent.toLowerCase().includes(filter.value.trim().toLowerCase());
  }
});

const creation = document.querySelector(".create-form");
if (creation) {
  const { app, mode, resource_id, permission, resource_type, external } = creation.elements;
  function resourceOptions() {
    const resources = JSON.parse(app.selectedOptions[0].dataset.resources);
    permission.replaceChildren();
    for (const resource of resources) {
      for (const value of resource.permissions) {
        const option = new Option(resource.resource_type + " · " + value, value);
        option.dataset.type = resource.resource_type;
        option.dataset.hint = resource.resource_id_description || "";
        permission.add(option);
      }
    }
  }
  function updateName() {
    const slug = resource_id.value.toLowerCase().replace(/[^a-z0-9_]+/g, "-").replace(/^-|-$/g, "");
    resource_id.placeholder = permission.selectedOptions[0].dataset.hint;
    resource_type.value = permission.selectedOptions[0].dataset.type;
    creation.querySelector(".name-preview").textContent =
      ["app", app.value, slug || "{resource}", permission.value].join("-");
  }
  function updateMode() {
    for (const field of creation.querySelectorAll("[data-mode]")) {
      const show = field.dataset.mode === "rules" ? mode.value !== "manual" :
        field.dataset.mode === "external" ? ["okta","entra"].includes(mode.value) :
        field.dataset.mode === mode.value;
      field.disabled = field.hidden = !show;
    }
    for (const option of external.options) {
      option.hidden = option.disabled = option.dataset.provider !== mode.value;
    }
    external.selectedIndex = Array.from(external.options).findIndex(o => !o.disabled);
  }
  app.addEventListener("change", () => { resourceOptions(); updateName(); });
  resource_id.addEventListener("input", updateName);
  permission.addEventListener("change", updateName);
  mode.addEventListener("change", updateMode);
  resourceOptions();
  updateName();
  updateMode();
  creation.querySelector("[data-match]").onclick = async () => {
    const output = creation.querySelector("[data-matches]");
    try {
      const response = await fetch("/directory/actions/matches", {
        method: "POST", body: new FormData(creation)
      });
      if (!response.ok) throw Error();
      const { matches } = await response.json();
      output.textContent = matches.length + " matches · " + matches.join(", ");
    } catch {
      output.textContent = "Cannot preview. Check the rule and try again.";
    }
  };
}

// The server parses expressions. This editor only renders its validated tree.
for (const editor of document.querySelectorAll(".rule-editor")) {
  const fields = JSON.parse(editor.dataset.fields);
  const text = editor.querySelector("textarea");
  const tree = editor.querySelector("[data-tree]");
  const toggle = editor.querySelector("[data-switch]");
  const error = editor.querySelector("output");
  function control(tag, label, parent) {
    const node = document.createElement(tag);
    node.setAttribute("aria-label", label);
    parent.append(node);
    return node;
  }
  function choice(parent, label, values, value) {
    const node = control("select", label, parent);
    for (const v of values) node.add(new Option(v, v));
    node.value = value;
    return node;
  }
  function button(parent, label, click) {
    const node = control("button", label, parent);
    node.type = "button";
    node.className = "secondary-button compact-button";
    node.textContent = label;
    node.onclick = () => { click(); sync(); };
  }
  const sync = () => { text.value = tree.firstChild.expression(); };
  function draw(parent, [op, field, value], root = false) {
    const group = op === "AND" || op === "OR";
    const node = control(group ? "fieldset" : "div", group ? "Conditions" : "Condition", parent);
    if (group) {
      const join = choice(node, "Match", ["AND","OR"], op);
      const children = control("div", "Conditions", node);
      for (const child of field) draw(children, child);
      const blank = ["=", "department", ""];
      button(node, "+ Condition", () => draw(children, blank));
      button(node, "+ Group", () => draw(children, ["OR",[blank,blank]]));
      node.expression = () => "(" + Array.from(children.children, child => child.expression())
        .join(" " + join.value + " ") + ")";
    } else {
      node.className = "clause";
      const key = choice(node, "Attribute", fields, field);
      const comparison = choice(node, "Operator", ["=","!=","CONTAINS"], op);
      const input = control("input", "Value", node);
      input.value = value;
      input.required = true;
      node.expression = () => key.value + " " + comparison.value + " " + JSON.stringify(input.value);
    }
    if (!root) button(node, "Remove", () => {
      if (parent.children.length > 1) node.remove();
    });
  }
  tree.oninput = sync;
  toggle.onclick = async () => {
    error.textContent = "";
    if (tree.hidden) {
      const payload = new FormData();
      payload.set("_csrf_token", editor.closest("form").elements._csrf_token.value);
      payload.set("rule", text.value);
      try {
        const response = await fetch("/directory/actions/parse", {method:"POST", body:payload});
        const result = await response.json();
        if (!response.ok) { error.textContent = result.error; return; }
        tree.replaceChildren();
        draw(tree, Array.isArray(result.tree[1]) ? result.tree : ["AND",[result.tree]], true);
      } catch {
        error.textContent = "Could not open the builder. Your draft is unchanged.";
        return;
      }
    }
    tree.hidden = !tree.hidden;
    text.readOnly = !tree.hidden;
    toggle.textContent = tree.hidden ? "Visual builder" : "Edit expression";
  };
}
