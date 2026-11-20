# Changelog

assess uses semantic versioning.

## 0.1.0

The first beta. Projects use the format `assess/v1beta1`.

What is in it:

- Projects written as YAML files: the item, assets, damage scenarios, threat scenarios with attack steps and controls,
  and risks with their treatment. `assess init` makes a project, and `assess generate` writes the repetitive records.
- Calculation of attack feasibility, impact and risk from a policy that you can change. `assess explain` shows every
  step of a result.
- Rules in CEL that `assess lint` checks, with a basic set that comes with a new project.
- A report as one HTML page, with attack trees and a page template that you can change.
- Iterations. `assess finalize` closes the treatment decisions in a hash chain, `assess verify` finds a change to it,
  and `assess sign` adds your signature.
- Commands for programs: `-format json`, `apply`, `delete`, `export`, `describe` and `open`.
- `assess serve`, a web interface on your own computer. It guides you along the steps, searches, edits records in forms, shows what a
  change does to the risk before you save it, and decides the risks in one table.
- `apply` says in JSON what a change does to the calculation (`effects`). A change can say what it read (`was`, `new`), and assess refuses
  to overwrite what someone else changed since. `apply` also writes the plain files, `assess.yaml`, `project.yaml` and the policy, as a whole.
- `assess sign` takes a signature that was made elsewhere (`-signature` with `-public`), so that a key never has to reach assess.
- In the web interface: edit the settings, sign in the browser, a warning when someone else changed what you are editing, and create a
  project in an empty folder.
- `examples/ota`, a finished example project.
- Attack trees read in the order an attacker works, from left to right up to the goal. A box shows its name and what it
  is, with the icon of its kind from the web interface, any of and all of sit between the boxes, and the easiest path
  runs in the colours of the logo, with the controls or before them. The report shows the diagram first, with the risk
  of each threat scenario in its line.
- The map: the architecture without the channels, on which the report and the web interface light up the flow of one
  function or one channel. Each function with a flow has a flow chart with one row for each step. `assess diagram`
  writes them with `-map` and `-function <id>`.
- The map shows the analysis: the highest risk with the controls on each asset, and the easiest path of each threat
  scenario on the parts its steps target, in the order of the attacker. The report and the web interface can show
  an attack tree on the map.
- A large attack tree opens on its focus: the easiest paths and their alternatives, folded, with the whole tree one
  click away (`assess diagram -threat <id> -focus`). Every step shows its own attack feasibility.
- The pictures in the report and the web interface follow the light and the dark theme and use the colours of
  assess. A picture written as a file carries the logo, and so does the bar of the report.
- The script of the report ran in no browser when assess was built from a checkout with Windows line endings, because
  its hash no longer matched. It is now hashed as the browser reads it.

Known limits of this beta:

- The numbers in the policy that comes with assess are examples. Check them before you rely on a result.
- Signing keys must be ed25519 keys in PKCS#8 form, without a passphrase.
- The tests have only run on macOS so far. Where there is no `flock`, as on Windows, assess locks a project with a lock
  file instead. That code is written but not yet tested on Windows.
- This is a beta, so expect some bugs. Later versions fix them and add features.
