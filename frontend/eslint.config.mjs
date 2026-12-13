import js from "@eslint/js";
import tseslint from "typescript-eslint";
import security from "eslint-plugin-security";

export default tseslint.config(
  { ignores: ["node_modules/**"] },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  security.configs.recommended,
  {
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      // DOM XSS sinks: build nodes with createElement/textContent only.
      "no-restricted-properties": [
        "error",
        { property: "innerHTML", message: "Use textContent or DOM APIs." },
        { property: "outerHTML", message: "Use textContent or DOM APIs." },
        { property: "insertAdjacentHTML", message: "Use DOM APIs." },
      ],
      "no-restricted-syntax": [
        "error",
        { selector: "CallExpression[callee.object.name='document'][callee.property.name=/^(write|writeln)$/]", message: "No document.write." },
      ],
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
);
