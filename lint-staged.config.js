"use strict";

module.exports = {
  // A function so lint-staged does not append the staged files: the whole
  // suite runs regardless.
  "*": [() => "npm test", "prettier --ignore-unknown --write"],
  // ESLint is only configured for JavaScript, TypeScript is checked by tsc.
  "*.{,c,m}js": "eslint --ignore-pattern '!*'",
  "*.ts": () => "npm run test:types",
};
