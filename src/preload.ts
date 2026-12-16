/**
 * Boot-order preload for preset-plane plugin links.
 *
 * The collection's preset declaration rows reference the preset-plane
 * sub-plugins by bare package name, and the host loads every profile entry
 * concurrently. Running the link heal during the collection's own plugin
 * `apply` can therefore lose the race against the preset rows' first mount on
 * the very first boot after `dsh plugin add`. This module is a tiny host row
 * placed ahead of the preset rows in the bundle patch; its module evaluation
 * materializes the links synchronously before the preset rows resolve their
 * modules. The actual plugin is intentionally inert.
 */

import { healPresetPlanePlugins } from './manager.ts'

export const name = 'dsh-redteam-model-preload'
export const inject: string[] = []

export function apply(): void {}

try {
  healPresetPlanePlugins()
} catch {
  /* the host plugin reports profile state to the settings page instead. */
}
