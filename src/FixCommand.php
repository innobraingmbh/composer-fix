<?php

namespace Innobrain\ComposerFix;

use Composer\Command\BaseCommand;
use Composer\Composer;
use Composer\DependencyResolver\CooldownPoolFilter;
use Composer\DependencyResolver\Request;
use Composer\Factory;
use Composer\Installer;
use Composer\IO\IOInterface;
use Composer\IO\NullIO;
use Composer\Json\JsonManipulator;
use Composer\Package\AliasPackage;
use Composer\Package\PackageInterface;
use Composer\Plugin\CommandEvent;
use Composer\Plugin\PluginEvents;
use Composer\Policy\ListPolicyConfig;
use Composer\Policy\PolicyConfig;
use Composer\Repository\InstalledRepository;
use Composer\Repository\RepositorySet;
use Composer\Repository\RepositoryUtils;
use Composer\Semver\Constraint\Constraint;
use Composer\Semver\Constraint\ConstraintInterface;
use Composer\Semver\Constraint\MatchAllConstraint;
use Composer\Semver\Constraint\MultiConstraint;
use Composer\Semver\VersionParser;
use RuntimeException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\NullOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

class FixCommand extends BaseCommand
{
    private bool $json = false;

    protected function configure(): void
    {
        $this
            ->setName('fix')
            ->setDescription('Updates packages flagged by composer audit to non-vulnerable versions')
            ->setDefinition([
                new InputOption('no-dev', null, InputOption::VALUE_NONE, 'Ignore require-dev packages in the audit.'),
                new InputOption('force', null, InputOption::VALUE_NONE, 'Bump composer.json constraints when the safe version is out of range (may include breaking changes).'),
                new InputOption('dry-run', null, InputOption::VALUE_NONE, 'Show what would change without touching composer.json, the lock file, or vendor.'),
                new InputOption('with-dependencies', 'w', InputOption::VALUE_NONE, 'Also update the dependencies of the affected packages, except root requirements.'),
                new InputOption('with-all-dependencies', 'W', InputOption::VALUE_NONE, 'Also update the dependencies of the affected packages, including root requirements.'),
                new InputOption('ignore-unreachable', null, InputOption::VALUE_NONE, 'Ignore repositories that are unreachable or return a non-200 status code.'),
                new InputOption('no-fail', null, InputOption::VALUE_NONE, 'Exit 0 even when packages remain vulnerable after the update.'),
                new InputOption('json', null, InputOption::VALUE_NONE, 'Print a machine-readable result as the last line of stdout; messages move to stderr.'),
            ])
            ->setHelp(
                <<<'EOT'
Audits installed packages and updates those with security advisories to a version
that is no longer affected.

By default it updates only within your existing composer.json constraints, like a
normal <info>composer update</info>. Packages whose safe version is not reachable —
out of range, blocked by dependents, held back by a cooldown, or unfixable —
are skipped and reported, so the reachable fixes still land.

When the affected packages cannot update on their own — a safe version needs a
newer version of a locked dependency — the dependencies that must move are
updated too, like <info>--with-dependencies --minimal-changes</info>.

A branch head (dev version) is never treated as a fix: when only e.g. 10.x-dev
escapes an advisory the package is reported as unfixable instead of updated to
an untagged build.

<info>--force</info> first bumps the affected root constraints to the lowest safe version,
like <info>npm audit fix --force</info>, which may pull in breaking changes. Use
<info>--dry-run</info> to preview the plan.

After updating, any package whose php requirement exceeds the project's php
floor (config.platform.php, or the lower bound of require.php) is reported as
a warning.

When vendor is not installed (e.g. a fresh clone), the audit falls back to the
lock file, like <info>composer audit --locked</info>.

<info>--json</info> prints a machine-readable summary as the last line of stdout
(update scripts may write to stdout before it) and moves all other output to stderr.

Exits 1 when packages remain vulnerable after the update; pass <info>--no-fail</info>
to exit 0 anyway.
EOT
            )
        ;
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = $this->getIO();
        $composer = $this->requireComposer();
        $this->dispatchCommandEvent($composer, $input, $output);

        $noDev = (bool) $input->getOption('no-dev');
        $dryRun = (bool) $input->getOption('dry-run');
        $force = (bool) $input->getOption('force');
        $ignoreUnreachable = (bool) $input->getOption('ignore-unreachable');
        $noFail = (bool) $input->getOption('no-fail');
        $this->json = (bool) $input->getOption('json');

        $installed = $this->installedPackages($composer);
        $scan = $this->scan($composer, $this->auditedPackages($composer, $installed, $noDev), $ignoreUnreachable);

        foreach ($scan->unreachableRepos as $message) {
            $io->writeError('<warning>[composer-fix] '.$message.'</warning>');
        }

        if ($scan->isClean()) {
            $this->write($io, '<info>[composer-fix] No security vulnerability advisories found for installed packages.</info>');

            return $this->finish($output, $scan, new FixPlan(), residual: $scan, exitCode: 0);
        }

        $this->reportVulnerabilities($io, $scan);

        $plan = $this->plan($composer, $scan, $installed, $force);
        $this->reportPlan($io, $plan, $dryRun);

        $composerFile = Factory::getComposerFile();
        $lockFile = Factory::getLockFile($composerFile);
        $composerBackup = null;
        $lockBackup = null;

        if (! $dryRun && $plan->hasBumps()) {
            $composerBackup = file_get_contents($composerFile);
            $lockBackup = file_exists($lockFile) ? file_get_contents($lockFile) : null;

            $this->applyBumps($composerFile, $plan);

            $this->resetComposer();
            $composer = $this->requireComposer();
            $this->dispatchCommandEvent($composer, $input, $output);
        }

        $allowList = $plan->allowList();

        if ($allowList === []) {
            $this->write($io, '<warning>[composer-fix] No affected package has a reachable safe version — nothing to update.</warning>');

            if ($dryRun) {
                return $this->finish($output, $scan, $plan, exitCode: 0);
            }

            return $this->finish($output, $scan, $plan, residual: $scan, exitCode: $this->reportResidual($io, $scan, $force, $noFail));
        }

        $this->write($io, $dryRun
            ? '<info>[composer-fix] Dry run — simulating an in-range update of the affected packages.</info>'
            : '<info>[composer-fix] Updating affected packages...</info>');

        try {
            $exitCode = $this->runUpdate($input, $io, $composer, $allowList, $dryRun);
        } catch (Throwable $e) {
            $this->restore($io, $composerFile, $composerBackup, $lockFile, $lockBackup);

            throw $e;
        }

        if ($exitCode !== 0) {
            $this->restore($io, $composerFile, $composerBackup, $lockFile, $lockBackup);

            return $this->finish($output, $scan, $plan, exitCode: $exitCode);
        }

        if ($dryRun) {
            return $this->finish($output, $scan, $plan, exitCode: 0);
        }

        $this->resetComposer();
        $composer = $this->requireComposer();
        $freshInstalled = $this->installedPackages($composer);
        $freshAudited = $this->auditedPackages($composer, $freshInstalled, $noDev);

        $updated = $this->updatedVersions($scan, $freshInstalled);
        $platformWarnings = $this->platformWarnings($composer, $freshAudited);
        $this->reportPlatformWarnings($io, $platformWarnings);

        $residual = $this->scan($composer, $freshAudited, $ignoreUnreachable);

        return $this->finish(
            $output,
            $scan,
            $plan,
            updated: $updated,
            residual: $residual,
            platformWarnings: $platformWarnings,
            exitCode: $this->reportResidual($io, $residual, $force, $noFail),
        );
    }

    /**
     * Composer's own update commands dispatch this event too.
     */
    private function dispatchCommandEvent(Composer $composer, InputInterface $input, OutputInterface $output): void
    {
        $event = new CommandEvent(PluginEvents::COMMAND, 'fix', $input, $output);

        $composer->getEventDispatcher()->dispatch($event->getName(), $event);
    }

    /**
     * @param  list<PackageInterface>  $packages
     */
    private function scan(Composer $composer, array $packages, bool $ignoreUnreachable): ScanResult
    {
        if ($packages === []) {
            return new ScanResult([], []);
        }

        $result = $this->createRepositorySet($composer)->getMatchingSecurityAdvisories($packages, false, $ignoreUnreachable);
        $packagesByName = $this->packagesByName($packages);
        $vulnerabilities = [];

        foreach ($result['advisories'] as $name => $advisories) {
            if ($advisories === [] || ! isset($packagesByName[$name])) {
                continue;
            }

            $vulnerabilities[] = new Vulnerability($packagesByName[$name], array_values($advisories));
        }

        return new ScanResult($vulnerabilities, $result['unreachableRepos']);
    }

    /**
     * @return list<PackageInterface>
     */
    private function installedPackages(Composer $composer): array
    {
        $installedRepo = new InstalledRepository([$composer->getRepositoryManager()->getLocalRepository()]);
        $packages = $installedRepo->getPackages();

        if ($packages === []) {
            return $this->lockedPackages($composer);
        }

        return array_values($packages);
    }

    /**
     * @return list<PackageInterface>
     */
    private function lockedPackages(Composer $composer): array
    {
        $locker = $composer->getLocker();

        if (! $locker->isLocked()) {
            throw new RuntimeException('[composer-fix] No installed packages and no lock file — nothing to audit. Run composer install or composer update first.');
        }

        $this->getIO()->writeError('<info>[composer-fix] vendor/ is not installed — auditing the lock file instead.</info>');

        return array_values($locker->getLockedRepository(true)->getPackages());
    }

    /**
     * @param  list<PackageInterface>  $installed
     * @return list<PackageInterface>
     */
    private function auditedPackages(Composer $composer, array $installed, bool $noDev): array
    {
        if (! $noDev) {
            return $installed;
        }

        return array_values(RepositoryUtils::filterRequiredPackages($installed, $composer->getPackage()));
    }

    /**
     * @param  list<PackageInterface>  $packages
     * @return array<string, PackageInterface>
     */
    private function packagesByName(array $packages): array
    {
        $packagesByName = [];

        foreach ($packages as $package) {
            if (! $package instanceof AliasPackage) {
                $packagesByName[$package->getName()] = $package;
            }
        }

        return $packagesByName;
    }

    private function createRepositorySet(Composer $composer): RepositorySet
    {
        $rootPackage = $composer->getPackage();
        $repoSet = new RepositorySet($rootPackage->getMinimumStability(), $rootPackage->getStabilityFlags());

        foreach ($composer->getRepositoryManager()->getRepositories() as $repository) {
            $repoSet->addRepository($repository);
        }

        return $repoSet;
    }

    /**
     * Skipped packages stay off the update allow list so one
     * unfixable package (EOL major, fix only in the next major) cannot trip
     * Composer's advisory policy and fail the whole solve.
     *
     * @param  list<PackageInterface>  $installed
     */
    private function plan(Composer $composer, ScanResult $scan, array $installed, bool $force): FixPlan
    {
        $rootPackage = $composer->getPackage();
        $requires = $rootPackage->getRequires();
        $devRequires = $rootPackage->getDevRequires();

        $repoSet = $this->createRepositorySet($composer);
        $installable = $this->installableVersions($repoSet, $composer, $scan->names());

        $bumps = [];
        $updatable = [];
        $skipped = [];

        foreach ($scan->vulnerabilities as $vulnerability) {
            $name = $vulnerability->name();
            $rootLink = $requires[$name] ?? $devRequires[$name] ?? null;
            $candidates = $installable[$name] ?? [];
            $allowedByDependents = $this->matching($candidates, $this->dependentsConstraint($installed, $name));

            if ($force && $rootLink !== null) {
                $safe = $vulnerability->lowestSafeVersion($allowedByDependents);

                if ($safe !== null) {
                    $bumps[] = new ConstraintBump(
                        $name,
                        isset($requires[$name]) ? 'require' : 'require-dev',
                        $rootLink->getPrettyConstraint(),
                        '^'.ltrim($safe->getPrettyVersion(), 'vV'),
                        $safe->getPrettyVersion(),
                    );

                    continue;
                }
            }

            $inRange = $this->matching($allowedByDependents, $rootLink?->getConstraint() ?? new MatchAllConstraint());

            if ($vulnerability->lowestSafeVersion($inRange) !== null) {
                $updatable[] = $name;
            } else {
                $skipped[] = $this->classifySkip($repoSet, $vulnerability, $candidates, $allowedByDependents);
            }
        }

        return new FixPlan($bumps, $updatable, $skipped);
    }

    /**
     * @param  list<PackageInterface>  $installed
     */
    private function dependentsConstraint(array $installed, string $name): ConstraintInterface
    {
        $constraints = [];

        foreach ($installed as $package) {
            $link = $package->getRequires()[$name] ?? null;

            if ($link !== null) {
                $constraints[] = $link->getConstraint();
            }
        }

        return MultiConstraint::create($constraints, true);
    }

    /**
     * @param  list<PackageInterface>  $candidates
     * @return list<PackageInterface>
     */
    private function matching(array $candidates, ConstraintInterface $constraint): array
    {
        return array_values(array_filter(
            $candidates,
            static fn (PackageInterface $candidate): bool => $constraint->matches(new Constraint('==', $candidate->getVersion())),
        ));
    }

    /**
     * @param  list<PackageInterface>  $candidates
     * @param  list<PackageInterface>  $allowedByDependents
     */
    private function classifySkip(RepositorySet $repoSet, Vulnerability $vulnerability, array $candidates, array $allowedByDependents): SkippedFix
    {
        $name = $vulnerability->name();

        $safe = $vulnerability->lowestSafeVersion($allowedByDependents);

        if ($safe !== null) {
            return new SkippedFix($name, SkippedFix::OUT_OF_RANGE, $safe->getPrettyVersion());
        }

        $safe = $vulnerability->lowestSafeVersion($candidates);

        if ($safe !== null) {
            return new SkippedFix($name, SkippedFix::TRANSITIVE, $safe->getPrettyVersion());
        }

        $published = $repoSet->findPackages($name);
        $safe = $vulnerability->lowestSafeVersion($published);

        if ($safe !== null) {
            return new SkippedFix($name, SkippedFix::HELD_BACK, $safe->getPrettyVersion());
        }

        if ($vulnerability->lowestSafeVersion($published, allowDev: true) !== null) {
            return new SkippedFix($name, SkippedFix::DEV_ONLY);
        }

        return new SkippedFix($name, SkippedFix::UNFIXABLE);
    }

    /**
     * Versions that survive a real pool build — built through the live event
     * dispatcher and Composer's cooldown, so pool-filtering plugins (e.g.
     * soak-time) and the cooldown prune them just as they will during the update.
     *
     * @param  list<string>  $names
     * @return array<string, list<PackageInterface>>
     */
    private function installableVersions(RepositorySet $repoSet, Composer $composer, array $names): array
    {
        $request = new Request();

        foreach ($names as $name) {
            $request->requireName($name);
        }

        $request->restrictPackages($names);

        $cooldownFilter = $this->cooldownFilter($composer);

        $pool = $cooldownFilter === null
            ? $repoSet->createPool($request, $this->getIO(), $composer->getEventDispatcher())
            : $repoSet->createPool($request, $this->getIO(), $composer->getEventDispatcher(), cooldownPoolFilter: $cooldownFilter);

        $byName = [];

        foreach ($pool->getPackages() as $package) {
            $byName[$package->getName()][] = $package;
        }

        return $byName;
    }

    /**
     * The same cooldown filter Composer 2.11's Installer applies during the update.
     */
    private function cooldownFilter(Composer $composer): ?CooldownPoolFilter
    {
        if (! class_exists(CooldownPoolFilter::class)) {
            return null;
        }

        $policy = PolicyConfig::fromConfig($composer->getConfig());

        if (! $policy->enabled || ! $policy->cooldown->shouldBlock(ListPolicyConfig::BLOCK_SCOPE_UPDATE)) {
            return null;
        }

        return new CooldownPoolFilter($policy->cooldown);
    }

    private function applyBumps(string $composerFile, FixPlan $plan): void
    {
        $manipulator = new JsonManipulator((string) file_get_contents($composerFile));

        foreach ($plan->bumps as $bump) {
            if (! $manipulator->addLink($bump->requireKey, $bump->name, $bump->to)) {
                throw new RuntimeException(sprintf(
                    '[composer-fix] Unable to rewrite the "%s" constraint for %s in %s — bump it manually.',
                    $bump->requireKey,
                    $bump->name,
                    $composerFile,
                ));
            }
        }

        file_put_contents($composerFile, $manipulator->getContents());
    }

    private function restore(IOInterface $io, string $composerFile, ?string $composerBackup, string $lockFile, ?string $lockBackup): void
    {
        if ($composerBackup === null) {
            return;
        }

        file_put_contents($composerFile, $composerBackup);

        if ($lockBackup !== null) {
            file_put_contents($lockFile, $lockBackup);
        } elseif (file_exists($lockFile)) {
            unlink($lockFile);
        }

        $io->writeError('<error>[composer-fix] Update failed — restored composer.json'.($lockBackup !== null ? ' and composer.lock' : '').'.</error>');
    }

    private function runUpdate(InputInterface $input, IOInterface $io, Composer $composer, array $allowList, bool $dryRun): int
    {
        $transitiveFlag = $this->transitiveFlag($input);

        if ($transitiveFlag === Request::UPDATE_ONLY_LISTED && $this->failsToResolveWithoutDependencies($input, $io, $allowList)) {
            $this->write($io, '<info>[composer-fix] The affected packages cannot update on their own — also updating the dependencies they need, like -w --minimal-changes.</info>');

            return $this->installer($io, $composer, $allowList, Request::UPDATE_LISTED_WITH_TRANSITIVE_DEPS_NO_ROOT_REQUIRE)
                ->setMinimalUpdate()
                ->setDryRun($dryRun)
                ->run();
        }

        return $this->installer($io, $composer, $allowList, $transitiveFlag)->setDryRun($dryRun)->run();
    }

    private function failsToResolveWithoutDependencies(InputInterface $input, IOInterface $io, array $allowList): bool
    {
        $silentIo = new NullIO();

        foreach ($io->getAuthentications() as $repositoryName => $authentication) {
            $silentIo->setAuthentication($repositoryName, $authentication['username'], $authentication['password']);
        }

        $composer = $this->createComposerInstance($input, $silentIo);
        $this->dispatchCommandEvent($composer, $input, new NullOutput());

        $exitCode = $this->installer($silentIo, $composer, $allowList, Request::UPDATE_ONLY_LISTED)
            ->setInstall(false)
            ->setWriteLock(false)
            ->setRunScripts(false)
            ->setAudit(false)
            ->run();

        return $exitCode === Installer::ERROR_DEPENDENCY_RESOLUTION_FAILED;
    }

    private function installer(IOInterface $io, Composer $composer, array $allowList, int $transitiveFlag): Installer
    {
        $devMode = $composer->getRepositoryManager()->getLocalRepository()->getDevMode() ?? true;

        return Installer::create($io, $composer)
            ->setUpdate(true)
            ->setUpdateAllowList($allowList)
            ->setUpdateAllowTransitiveDependencies($transitiveFlag)
            ->setDevMode($devMode)
            ->setOptimizeAutoloader((bool) $composer->getConfig()->get('optimize-autoloader'))
            ->setPreferStable($composer->getPackage()->getPreferStable());
    }

    private function transitiveFlag(InputInterface $input): int
    {
        if ($input->getOption('with-all-dependencies')) {
            return Request::UPDATE_LISTED_WITH_TRANSITIVE_DEPS;
        }

        if ($input->getOption('with-dependencies')) {
            return Request::UPDATE_LISTED_WITH_TRANSITIVE_DEPS_NO_ROOT_REQUIRE;
        }

        return Request::UPDATE_ONLY_LISTED;
    }

    private function reportVulnerabilities(IOInterface $io, ScanResult $scan): void
    {
        $this->write($io, sprintf(
            '<warning>[composer-fix] Found %d advisory(ies) affecting %d installed package(s):</warning>',
            $scan->advisoryCount(),
            count($scan->vulnerabilities),
        ));

        foreach ($scan->vulnerabilities as $vulnerability) {
            $severity = $vulnerability->highestSeverity();

            $this->write($io, sprintf(
                '  <info>%s</info> (%s)%s',
                $vulnerability->name(),
                $vulnerability->prettyInstalledVersion(),
                $severity !== null ? ' — '.$severity : '',
            ));

            foreach ($vulnerability->advisories as $advisory) {
                $this->write($io, sprintf(
                    '    %s%s',
                    $advisory->title,
                    $advisory->cve !== null && $advisory->cve !== '' ? ' ('.$advisory->cve.')' : '',
                ));

                if ($io->isVerbose() && $advisory->link !== null && $advisory->link !== '') {
                    $this->write($io, '      '.$advisory->link);
                }
            }
        }
    }

    private function reportPlan(IOInterface $io, FixPlan $plan, bool $dryRun): void
    {
        foreach ($plan->bumps as $bump) {
            $this->write($io, sprintf(
                '<info>[composer-fix] %s %s: %s -> %s (safe: %s)%s</info>',
                $dryRun ? 'Would bump' : 'Bumping',
                $bump->name,
                $bump->from,
                $bump->to,
                $bump->safeVersion,
                $bump->requireKey === 'require-dev' ? ' [require-dev]' : '',
            ));
        }

        foreach ($plan->skipped as $skip) {
            $io->writeError($this->skipMessage($skip));
        }
    }

    private function skipMessage(SkippedFix $skip): string
    {
        return match ($skip->reason) {
            SkippedFix::OUT_OF_RANGE => sprintf(
                '<warning>[composer-fix] %s: safe version %s is outside the current constraint — skipping. Run composer fix --force to bump it.</warning>',
                $skip->name,
                $skip->safeVersion,
            ),
            SkippedFix::TRANSITIVE => sprintf(
                '<warning>[composer-fix] %s: safe version %s is excluded by the constraints of its dependents — skipping. Update the dependents or require the package directly.</warning>',
                $skip->name,
                $skip->safeVersion,
            ),
            SkippedFix::HELD_BACK => sprintf(
                '<warning>[composer-fix] %s %s is safe but held back by a cooldown (Composer\'s or a pool filter such as soak-time) — skipping. Re-run once it ages out, or exempt the package (SOAK_TIME_SKIP=%s for soak-time, "policy.cooldown.ignore" for Composer).</warning>',
                $skip->name,
                $skip->safeVersion,
                $skip->name,
            ),
            SkippedFix::DEV_ONLY => sprintf(
                '<warning>[composer-fix] %s: only a dev branch escapes the advisory — a branch head is not a fix, skipping. Wait for a tagged release.</warning>',
                $skip->name,
            ),
            default => sprintf(
                '<error>[composer-fix] No published version of %s escapes the advisory — cannot fix automatically.</error>',
                $skip->name,
            ),
        };
    }

    /**
     * @param  list<PackageInterface>  $freshInstalled
     * @return list<array{package: string, from: string, to: string}>
     */
    private function updatedVersions(ScanResult $scan, array $freshInstalled): array
    {
        $installedByName = $this->packagesByName($freshInstalled);
        $updated = [];

        foreach ($scan->vulnerabilities as $vulnerability) {
            $newVersion = ($installedByName[$vulnerability->name()] ?? null)?->getPrettyVersion();

            if ($newVersion !== null && $newVersion !== $vulnerability->prettyInstalledVersion()) {
                $updated[] = [
                    'package' => $vulnerability->name(),
                    'from' => $vulnerability->prettyInstalledVersion(),
                    'to' => $newVersion,
                ];
            }
        }

        return $updated;
    }

    /**
     * @param  list<PackageInterface>  $installed
     * @return list<array{package: string, requiresPhp: string, platformPhp: string}>
     */
    private function platformWarnings(Composer $composer, array $installed): array
    {
        $platform = $composer->getConfig()->get('platform');
        $configured = is_array($platform) ? ($platform['php'] ?? null) : null;

        if ($configured !== null) {
            $floor = (new VersionParser())->normalize((string) $configured);
            $floorLabel = $configured.' (config.platform.php)';
        } else {
            $phpLink = $composer->getPackage()->getRequires()['php'] ?? null;

            if ($phpLink === null) {
                return [];
            }

            $floor = $phpLink->getConstraint()->getLowerBound()->getVersion();
            $floorLabel = $phpLink->getPrettyConstraint().' (require.php)';
        }

        $floorVersion = new Constraint('==', $floor);
        $platformWarnings = [];

        foreach ($this->packagesByName($installed) as $package) {
            $link = $package->getRequires()['php'] ?? null;

            if ($link !== null && ! $link->getConstraint()->matches($floorVersion)) {
                $platformWarnings[] = [
                    'package' => $package->getName(),
                    'requiresPhp' => $link->getPrettyConstraint(),
                    'platformPhp' => $floorLabel,
                ];
            }
        }

        return $platformWarnings;
    }

    /**
     * @param  list<array{package: string, requiresPhp: string, platformPhp: string}>  $platformWarnings
     */
    private function reportPlatformWarnings(IOInterface $io, array $platformWarnings): void
    {
        foreach ($platformWarnings as $warning) {
            $io->writeError(sprintf(
                '<warning>[composer-fix] %s requires php %s, above the project floor of %s — the lock may not install on every php the project supports.</warning>',
                $warning['package'],
                $warning['requiresPhp'],
                $warning['platformPhp'],
            ));
        }
    }

    private function reportResidual(IOInterface $io, ScanResult $scan, bool $force, bool $noFail): int
    {
        if ($scan->isClean()) {
            $this->write($io, '<info>[composer-fix] All advisories resolved.</info>');

            return 0;
        }

        $io->writeError(sprintf(
            '<warning>[composer-fix] %d package(s) still vulnerable:</warning>',
            count($scan->vulnerabilities),
        ));

        foreach ($scan->vulnerabilities as $vulnerability) {
            $io->writeError('  <comment>'.$vulnerability->name().'</comment> ('.$vulnerability->prettyInstalledVersion().')');
        }

        $io->writeError($force
            ? '<warning>[composer-fix] Some safe versions are held back by a cooldown or need manual changes — see above.</warning>'
            : '<warning>[composer-fix] Safe versions are out of range or held back. '
                .'Try `composer fix --force` (bump constraints) or `composer fix -W` (also update dependencies).</warning>');

        return $noFail ? 0 : 1;
    }

    /**
     * @param  list<array{package: string, from: string, to: string}>  $updated
     * @param  list<array{package: string, requiresPhp: string, platformPhp: string}>  $platformWarnings
     */
    private function finish(
        OutputInterface $output,
        ScanResult $scan,
        FixPlan $plan,
        int $exitCode,
        array $updated = [],
        ?ScanResult $residual = null,
        array $platformWarnings = [],
    ): int {
        if (! $this->json) {
            return $exitCode;
        }

        $result = [
            'advisories' => array_map(static fn (Vulnerability $vulnerability): array => [
                'package' => $vulnerability->name(),
                'installed' => $vulnerability->prettyInstalledVersion(),
                'severity' => $vulnerability->highestSeverity(),
                'advisories' => array_map(static fn ($advisory): array => [
                    'title' => $advisory->title,
                    'cve' => $advisory->cve,
                    'link' => $advisory->link,
                ], $vulnerability->advisories),
            ], $scan->vulnerabilities),
            'planned' => $plan->allowList(),
            'bumped' => array_map(static fn (ConstraintBump $bump): array => [
                'package' => $bump->name,
                'requireKey' => $bump->requireKey,
                'from' => $bump->from,
                'to' => $bump->to,
                'safeVersion' => $bump->safeVersion,
            ], $plan->bumps),
            'skipped' => array_map(static fn (SkippedFix $skip): array => [
                'package' => $skip->name,
                'reason' => $skip->reason,
                'safeVersion' => $skip->safeVersion,
            ], $plan->skipped),
            'updated' => $updated,
            'stillVulnerable' => $residual === null ? null : array_map(static fn (Vulnerability $vulnerability): array => [
                'package' => $vulnerability->name(),
                'installed' => $vulnerability->prettyInstalledVersion(),
            ], $residual->vulnerabilities),
            'platformWarnings' => $platformWarnings,
        ];

        $output->writeln(json_encode($result, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), OutputInterface::OUTPUT_RAW);

        return $exitCode;
    }

    private function write(IOInterface $io, string $message): void
    {
        $this->json ? $io->writeError($message) : $io->write($message);
    }
}
