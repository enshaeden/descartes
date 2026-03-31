document.addEventListener("DOMContentLoaded", () => {
  const forms = document.querySelectorAll("[data-break-glass-picker]");
  for (const form of forms) {
    initializeBreakGlassPicker(form);
  }
});

function initializeBreakGlassPicker(form) {
  const appSelect = form.querySelector('[data-break-glass="app"]');
  const resourceTypeSelect = form.querySelector('[data-break-glass="resource-type"]');
  const resourceSelect = form.querySelector('[data-break-glass="resource"]');
  const permissionSelect = form.querySelector('[data-break-glass="permission"]');
  const status = form.querySelector("[data-break-glass-status]");

  if (!appSelect || !resourceTypeSelect || !resourceSelect || !permissionSelect) {
    return;
  }

  const sync = () => {
    const selectedApp = appSelect.value;

    const resourceTypeOptions = Array.from(resourceTypeSelect.options);
    const validResourceTypes = resourceTypeOptions.filter((option) => {
      if (!option.value) {
        option.hidden = false;
        option.disabled = false;
        return false;
      }
      const matches = option.dataset.app === selectedApp;
      option.hidden = !matches;
      option.disabled = !matches;
      return matches;
    });

    if (!selectedApp) {
      resourceTypeSelect.value = "";
    } else if (
      resourceTypeSelect.value &&
      !validResourceTypes.some((option) => option.value === resourceTypeSelect.value)
    ) {
      resourceTypeSelect.value = "";
    }

    const selectedResourceType = resourceTypeSelect.value;
    const hasScopedOptions = validResourceTypes.length > 0;

    const resourceOptions = Array.from(resourceSelect.options);
    const validResources = resourceOptions.filter((option) => {
      if (!option.value) {
        option.hidden = false;
        option.disabled = false;
        return false;
      }
      const matches =
        option.dataset.app === selectedApp && option.dataset.resourceType === selectedResourceType;
      option.hidden = !matches;
      option.disabled = !matches;
      return matches;
    });

    if (!selectedResourceType) {
      resourceSelect.value = "";
    } else if (
      resourceSelect.value &&
      !validResources.some((option) => option.value === resourceSelect.value)
    ) {
      resourceSelect.value = "";
    }

    resourceTypeSelect.disabled = !selectedApp || !hasScopedOptions;
    resourceSelect.disabled = !selectedApp || !selectedResourceType;
    resourceSelect.required = Boolean(selectedResourceType);

    const selectedResource = resourceSelect.value;
    const permissionOptions = Array.from(permissionSelect.options);
    const validPermissions = permissionOptions.filter((option) => {
      if (!option.value) {
        option.hidden = false;
        option.disabled = false;
        return false;
      }

      const matchesApp = option.dataset.app === selectedApp;
      const optionResourceType = option.dataset.resourceType || "";
      const optionResourceId = option.dataset.resourceId || "";

      let matches = matchesApp;
      if (selectedResourceType) {
        matches = matches && optionResourceType === selectedResourceType;
        if (selectedResource) {
          matches = matches && optionResourceId === selectedResource;
        }
      } else {
        matches = matches && optionResourceType === "";
      }

      option.hidden = !matches;
      option.disabled = !matches;
      return matches;
    });

    if (
      permissionSelect.value &&
      !validPermissions.some((option) => option.value === permissionSelect.value)
    ) {
      permissionSelect.value = "";
    }
    if (!permissionSelect.value && validPermissions.length > 0) {
      permissionSelect.value = validPermissions[0].value;
    }

    permissionSelect.disabled = !selectedApp || validPermissions.length === 0;

    if (status) {
      if (!selectedApp) {
        status.textContent = "Choose an application to load allowed emergency-access options.";
      } else if (selectedResourceType) {
        status.textContent =
          "Scoped break-glass is selected. Choose the resource before granting access.";
      } else if (hasScopedOptions) {
        status.textContent =
          "This application has both app-level and scoped break-glass options. Add a scope only when needed.";
      } else {
        status.textContent = "Only app-level break-glass options are allowed for this application.";
      }
    }
  };

  appSelect.addEventListener("change", sync);
  resourceTypeSelect.addEventListener("change", sync);
  resourceSelect.addEventListener("change", sync);
  sync();
}
