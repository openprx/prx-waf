- **The custom-rule script engine is moved to a version without a memory-safety regression in method calls.**
  `rhai` is pinned to 1.26.1 until the upstream fix is released; 1.27.0 has an
  aliasing soundness regression in method calls on variables, the form custom-rule
  scripts use on request fields.
