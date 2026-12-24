import {startSafariBackground} from './safari-background.js';
// Only the dedicated Safari manifest loads this entry. Module evaluation owns
// one controller; the document fences survive a later background-page restart.
export const safariBackground=startSafariBackground(globalThis.browser);
