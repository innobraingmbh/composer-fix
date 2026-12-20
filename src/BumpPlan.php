<?php

namespace Innobrain\ComposerFix;

final class BumpPlan
{
    /**
     * @param  list<ConstraintBump>  $bumps
     * @param  list<string>  $updatable
     * @param  list<SkippedFix>  $skipped
     */
    public function __construct(
        public readonly array $bumps = [],
        public readonly array $updatable = [],
        public readonly array $skipped = [],
    ) {}

    public function hasBumps(): bool
    {
        return $this->bumps !== [];
    }

    /**
     * @return list<string>
     */
    public function allowList(): array
    {
        return array_merge(
            array_map(static fn (ConstraintBump $bump): string => $bump->name, $this->bumps),
            $this->updatable,
        );
    }
}
