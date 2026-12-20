<?php

namespace Innobrain\ComposerFix;

final class SkippedFix
{
    public const OUT_OF_RANGE = 'out-of-range';

    public const TRANSITIVE = 'transitive';

    public const HELD_BACK = 'held-back';

    public const DEV_ONLY = 'dev-only';

    public const UNFIXABLE = 'unfixable';

    public function __construct(
        public readonly string $name,
        public readonly string $reason,
        public readonly ?string $safeVersion = null,
    ) {}
}
