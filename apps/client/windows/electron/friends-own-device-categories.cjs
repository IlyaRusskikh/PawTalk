'use strict';

// Every category has its own bilateral Signal transcript and protected choice.
// A Relay transport permission alone grants none of these data rights.
const categories = Object.freeze(['nickname', 'friendship', 'text-history', 'thumbnail', 'poll', 'checklist']);
const isOwnDeviceCategory = value => categories.includes(value);

module.exports = { categories, isOwnDeviceCategory };
