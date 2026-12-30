#pragma once

namespace AesKeys
{
	/*
	* SilverPalace resource-key collection, ported from Backlane's built-in AesKeys plugin.
	*
	* Resolves the engine's native encryption-key manager from the client module, queries
	* every encrypted local .pak/.utoc container for its AES-256 key, validates the key by
	* decrypting and parsing the container index (PAK index SHA1 / IoStore directory), and
	* writes aes-keys.json, aes-report.json, missing-keys.csv, and (when enabled)
	* container-listing.json into the configured output directory.
	*
	* Safe to call more than once: previously exported keys are merged and re-validated,
	* keys that became available later are picked up on the next call, and container-listing.json
	* is only rewritten when the container/key snapshot changed or is missing.
	*/
	void CollectAndExport();
}
