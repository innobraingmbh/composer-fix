<?php

namespace Innobrain\ComposerFix\Tests;

use Composer\Advisory\SecurityAdvisory;
use Composer\Composer;
use Composer\Config;
use Composer\DependencyResolver\CooldownPoolFilter;
use Composer\EventDispatcher\EventDispatcher;
use Composer\IO\NullIO;
use Composer\Package\AliasPackage;
use Composer\Package\BasePackage;
use Composer\Package\Link;
use Composer\Package\Locker;
use Composer\Package\Package;
use Composer\Package\PackageInterface;
use Composer\Package\RootPackage;
use Composer\Repository\AdvisoryProviderInterface;
use Composer\Repository\ArrayRepository;
use Composer\Repository\InstalledArrayRepository;
use Composer\Repository\LockArrayRepository;
use Composer\Repository\RepositoryManager;
use Composer\Repository\RepositorySet;
use Composer\Semver\VersionParser;
use DateTimeImmutable;
use Innobrain\ComposerFix\ConstraintBump;
use Innobrain\ComposerFix\FixCommand;
use Innobrain\ComposerFix\FixPlan;
use Innobrain\ComposerFix\ScanResult;
use Innobrain\ComposerFix\SkippedFix;
use Innobrain\ComposerFix\Vulnerability;
use PHPUnit\Framework\Attributes\RequiresMethod;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ReflectionProperty;
use RuntimeException;
use Symfony\Component\Console\Output\BufferedOutput;

final class FixCommandTest extends TestCase
{
    public function test_falls_back_to_the_lock_file_when_vendor_is_not_installed(): void
    {
        $locked = new LockArrayRepository([$this->package('vendor/locked')]);

        $locker = $this->createMock(Locker::class);
        $locker->method('isLocked')->willReturn(true);
        $locker->expects($this->once())->method('getLockedRepository')->with(true)->willReturn($locked);

        $composer = $this->composer(new InstalledArrayRepository([]), $locker);

        $packages = $this->installedPackages($composer);

        $this->assertCount(1, $packages);
        $this->assertSame('vendor/locked', $packages[0]->getName());
    }

    public function test_fails_when_neither_vendor_nor_lock_file_exists(): void
    {
        $locker = $this->createMock(Locker::class);
        $locker->method('isLocked')->willReturn(false);
        $locker->expects($this->never())->method('getLockedRepository');

        $composer = $this->composer(new InstalledArrayRepository([]), $locker);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('nothing to audit');

        $this->installedPackages($composer);
    }

    public function test_prefers_installed_packages_when_vendor_exists(): void
    {
        $locker = $this->createMock(Locker::class);
        $locker->expects($this->never())->method('getLockedRepository');

        $composer = $this->composer(new InstalledArrayRepository([$this->package('vendor/installed')]), $locker);

        $packages = $this->installedPackages($composer);

        $this->assertCount(1, $packages);
        $this->assertSame('vendor/installed', $packages[0]->getName());
    }

    public function test_no_dev_leaves_dev_packages_out_of_the_audit(): void
    {
        $composer = new Composer();
        $composer->setPackage($this->rootRequiring('vendor/prod', '^1.0'));

        $installed = [$this->package('vendor/prod'), $this->package('vendor/devtool')];
        $method = new ReflectionMethod(FixCommand::class, 'auditedPackages');

        $audited = $method->invoke(new FixCommand(), $composer, $installed, true);

        $this->assertSame(['vendor/prod'], array_map(fn (PackageInterface $package) => $package->getName(), $audited));
        $this->assertSame($installed, $method->invoke(new FixCommand(), $composer, $installed, false));
    }

    public function test_scan_holds_the_real_package_when_the_lock_also_holds_its_alias(): void
    {
        $real = $this->package('acme/lib', '1.2.3');
        $alias = new AliasPackage($real, '1.0.0.0', '1.0.0');

        $advisories = new class([]) extends ArrayRepository implements AdvisoryProviderInterface
        {
            public function hasSecurityAdvisories(): bool
            {
                return true;
            }

            public function getSecurityAdvisories(array $packageConstraintMap, bool $allowPartialAdvisories = false): array
            {
                $affected = (new VersionParser())->parseConstraints('>=1.2.0,<1.2.5');
                $advisory = new SecurityAdvisory('acme/lib', 'ADVISORY-1', $affected, 'Test advisory', [['name' => 'test', 'remoteId' => '1']], new DateTimeImmutable());

                return ['namesFound' => ['acme/lib'], 'advisories' => ['acme/lib' => [$advisory]]];
            }
        };

        $repositoryManager = $this->createMock(RepositoryManager::class);
        $repositoryManager->method('getRepositories')->willReturn([$advisories]);

        $composer = new Composer();
        $composer->setPackage(new RootPackage('root/root', '1.0.0.0', '1.0.0'));
        $composer->setRepositoryManager($repositoryManager);

        $method = new ReflectionMethod(FixCommand::class, 'scan');
        $scan = $method->invoke(new FixCommand(), $composer, [$real, $alias], false);

        $this->assertCount(1, $scan->vulnerabilities);
        $this->assertSame('1.2.3', $scan->vulnerabilities[0]->prettyInstalledVersion());
    }

    public function test_plan_updates_a_package_pinned_with_a_stability_flag(): void
    {
        $root = $this->rootRequiring('vendor/flagged', '^2.0@beta');
        $root->setStabilityFlags(['vendor/flagged' => BasePackage::STABILITY_BETA]);

        $plan = $this->plan(
            $root,
            published: [$this->package('vendor/flagged', '2.0.0-beta1'), $this->package('vendor/flagged', '2.0.0-beta3')],
            installed: [$this->package('vendor/flagged', '2.0.0-beta1')],
            vulnerabilities: [$this->vulnerability('vendor/flagged', '2.0.0-beta1', '<2.0.0-beta3')],
        );

        $this->assertSame(['vendor/flagged'], $plan->updatable);
        $this->assertSame([], $plan->skipped);
    }

    public function test_plan_skips_a_fix_outside_the_root_constraint_as_out_of_range(): void
    {
        $plan = $this->plan(
            $this->rootRequiring('vendor/pkg', '~7.0.0'),
            published: [$this->package('vendor/pkg', '7.0.0'), $this->package('vendor/pkg', '7.1.0')],
            installed: [$this->package('vendor/pkg', '7.0.0')],
            vulnerabilities: [$this->vulnerability('vendor/pkg', '7.0.0', '<7.1.0')],
        );

        $this->assertSame(SkippedFix::OUT_OF_RANGE, $plan->skipped[0]->reason);
        $this->assertSame('7.1.0', $plan->skipped[0]->safeVersion);
    }

    public function test_plan_skips_a_fix_excluded_by_a_dependent_as_transitive(): void
    {
        $dependent = $this->package('dep/dep');
        $dependent->setRequires(['vendor/pkg' => $this->link('dep/dep', 'vendor/pkg', '~7.0.0')]);

        $plan = $this->plan(
            $this->rootRequiring('vendor/pkg', '^7.0'),
            published: [$this->package('vendor/pkg', '7.0.0'), $this->package('vendor/pkg', '7.1.0')],
            installed: [$this->package('vendor/pkg', '7.0.0'), $dependent],
            vulnerabilities: [$this->vulnerability('vendor/pkg', '7.0.0', '<7.1.0')],
        );

        $this->assertSame([], $plan->updatable);
        $this->assertSame(SkippedFix::TRANSITIVE, $plan->skipped[0]->reason);
        $this->assertSame('7.1.0', $plan->skipped[0]->safeVersion);
    }

    public function test_force_bumps_to_a_patch_level_caret_on_the_lowest_safe_version(): void
    {
        $plan = $this->plan(
            $this->rootRequiring('vendor/pkg', '^5.4'),
            published: [$this->package('vendor/pkg', '5.4.0'), $this->package('vendor/pkg', '5.4.20'), $this->package('vendor/pkg', '5.4.21')],
            installed: [$this->package('vendor/pkg', '5.4.0')],
            vulnerabilities: [$this->vulnerability('vendor/pkg', '5.4.0', '<5.4.20')],
            force: true,
        );

        $this->assertCount(1, $plan->bumps);
        $this->assertSame('require', $plan->bumps[0]->requireKey);
        $this->assertSame('^5.4', $plan->bumps[0]->from);
        $this->assertSame('^5.4.20', $plan->bumps[0]->to);
        $this->assertSame('5.4.20', $plan->bumps[0]->safeVersion);
    }

    public function test_force_never_bumps_past_a_dependents_constraint(): void
    {
        $dependent = $this->package('dep/dep');
        $dependent->setRequires(['vendor/pkg' => $this->link('dep/dep', 'vendor/pkg', '~7.0.0')]);

        $plan = $this->plan(
            $this->rootRequiring('vendor/pkg', '^7.0'),
            published: [$this->package('vendor/pkg', '7.0.0'), $this->package('vendor/pkg', '7.1.0')],
            installed: [$this->package('vendor/pkg', '7.0.0'), $dependent],
            vulnerabilities: [$this->vulnerability('vendor/pkg', '7.0.0', '<7.1.0')],
            force: true,
        );

        $this->assertSame([], $plan->bumps);
        $this->assertSame(SkippedFix::TRANSITIVE, $plan->skipped[0]->reason);
    }

    public function test_classify_skip_reports_out_of_range_when_only_the_root_constraint_blocks_the_fix(): void
    {
        $fix = $this->package('vendor/pkg', '8.0.0');

        $skip = $this->classifySkip(
            $this->vulnerability('vendor/pkg', '7.0.0', '<8.0.0'),
            candidates: [$fix],
            allowedByDependents: [$fix],
            published: [$this->package('vendor/pkg', '8.0.0')],
        );

        $this->assertSame(SkippedFix::OUT_OF_RANGE, $skip->reason);
        $this->assertSame('8.0.0', $skip->safeVersion);
    }

    public function test_classify_skip_reports_transitive_when_dependents_block_the_fix(): void
    {
        $skip = $this->classifySkip(
            $this->vulnerability('vendor/pkg', '7.0.0', '<8.0.0'),
            candidates: [$this->package('vendor/pkg', '8.0.0')],
            allowedByDependents: [],
            published: [$this->package('vendor/pkg', '8.0.0')],
        );

        $this->assertSame(SkippedFix::TRANSITIVE, $skip->reason);
        $this->assertSame('8.0.0', $skip->safeVersion);
    }

    public function test_classify_skip_reports_held_back_when_only_the_pool_lacks_the_fix(): void
    {
        $installable = $this->package('vendor/pkg', '7.1.0');

        $skip = $this->classifySkip(
            $this->vulnerability('vendor/pkg', '7.0.0', '<7.2.0'),
            candidates: [$installable],
            allowedByDependents: [$installable],
            published: [$this->package('vendor/pkg', '7.1.0'), $this->package('vendor/pkg', '7.2.0')],
        );

        $this->assertSame(SkippedFix::HELD_BACK, $skip->reason);
        $this->assertSame('7.2.0', $skip->safeVersion);
    }

    public function test_classify_skip_reports_dev_only_when_only_a_branch_head_escapes(): void
    {
        $skip = $this->classifySkip(
            $this->vulnerability('laravel/framework', '10.10.0', '<10.48.29'),
            candidates: [],
            allowedByDependents: [],
            published: [$this->package('laravel/framework', '10.x-dev')],
            minimumStability: 'dev',
        );

        $this->assertSame(SkippedFix::DEV_ONLY, $skip->reason);
    }

    public function test_classify_skip_reports_unfixable_when_nothing_escapes(): void
    {
        $installable = $this->package('vendor/pkg', '1.5.0');

        $skip = $this->classifySkip(
            $this->vulnerability('vendor/pkg', '1.0.0', '>=1.0.0'),
            candidates: [$installable],
            allowedByDependents: [$installable],
            published: [$this->package('vendor/pkg', '1.5.0')],
        );

        $this->assertSame(SkippedFix::UNFIXABLE, $skip->reason);
    }

    #[RequiresMethod(CooldownPoolFilter::class, 'filter')]
    public function test_installable_versions_leave_out_versions_still_in_composers_cooldown(): void
    {
        $versions = $this->installableVersions(['policy' => ['cooldown' => ['period' => '7 days']]], [
            $this->package('vendor/pkg', '1.0.1', released: '-30 days'),
            $this->package('vendor/pkg', '1.1.0', released: '-1 day'),
        ]);

        $this->assertSame(['1.0.1'], $versions);
    }

    public function test_installable_versions_keep_every_version_without_a_cooldown(): void
    {
        $versions = $this->installableVersions([], [
            $this->package('vendor/pkg', '1.0.1', released: '-30 days'),
            $this->package('vendor/pkg', '1.1.0', released: '-1 day'),
        ]);

        $this->assertSame(['1.0.1', '1.1.0'], $versions);
    }

    public function test_dependents_constraint_combines_the_constraints_of_installed_dependents(): void
    {
        $first = $this->package('dep/first');
        $first->setRequires(['vendor/pkg' => $this->link('dep/first', 'vendor/pkg', '^7.0')]);

        $second = $this->package('dep/second');
        $second->setRequires(['vendor/pkg' => $this->link('dep/second', 'vendor/pkg', '~7.2.0')]);

        $method = new ReflectionMethod(FixCommand::class, 'dependentsConstraint');
        $constraint = $method->invoke(new FixCommand(), [$first, $second, $this->package('vendor/unrelated')], 'vendor/pkg');

        $parser = new VersionParser();

        $this->assertTrue($constraint->matches($parser->parseConstraints('7.2.5')));
        $this->assertFalse($constraint->matches($parser->parseConstraints('7.9.0')));
        $this->assertFalse($constraint->matches($parser->parseConstraints('8.0.0')));
    }

    public function test_apply_bumps_keeps_the_order_of_the_require_block(): void
    {
        $composerFile = (string) tempnam(sys_get_temp_dir(), 'composer-fix');
        file_put_contents($composerFile, json_encode(['require' => ['laravel/framework' => '^11.0', 'guzzlehttp/guzzle' => '^7.0']], JSON_PRETTY_PRINT));

        $plan = new FixPlan([new ConstraintBump('guzzlehttp/guzzle', 'require', '^7.0', '^7.9.2', '7.9.2')]);

        (new ReflectionMethod(FixCommand::class, 'applyBumps'))->invoke(new FixCommand(), $composerFile, $plan);

        $require = json_decode((string) file_get_contents($composerFile), true)['require'];
        unlink($composerFile);

        $this->assertSame(['laravel/framework' => '^11.0', 'guzzlehttp/guzzle' => '^7.9.2'], $require);
    }

    public function test_json_output_prints_advisory_text_verbatim(): void
    {
        $advisory = new SecurityAdvisory(
            'vendor/pkg',
            'ADVISORY-1',
            (new VersionParser())->parseConstraints('<1.1.0'),
            'Stored XSS via <info> in widget',
            [['name' => 'test', 'remoteId' => '1']],
            new DateTimeImmutable(),
            null,
            'https://example.test/a\<b',
        );

        $scan = new ScanResult([new Vulnerability($this->package('vendor/pkg'), [$advisory])], []);

        $command = new FixCommand();
        (new ReflectionProperty(FixCommand::class, 'json'))->setValue($command, true);

        $output = new BufferedOutput();
        (new ReflectionMethod(FixCommand::class, 'finish'))->invoke($command, $output, $scan, new FixPlan(), 0);

        $result = json_decode($output->fetch(), true, flags: JSON_THROW_ON_ERROR);

        $this->assertSame('Stored XSS via <info> in widget', $result['advisories'][0]['advisories'][0]['title']);
        $this->assertSame('https://example.test/a\<b', $result['advisories'][0]['advisories'][0]['link']);
    }

    public function test_platform_warnings_flag_packages_above_the_configured_platform_php(): void
    {
        $composer = $this->composerWithPlatform(platformPhp: '8.1.0');

        $tooNew = $this->package('symfony/console', '8.0.0');
        $tooNew->setRequires(['php' => $this->link('symfony/console', 'php', '>=8.2')]);

        $fine = $this->package('psr/log', '3.0.0');
        $fine->setRequires(['php' => $this->link('psr/log', 'php', '>=8.0')]);

        $platformWarnings = $this->platformWarnings($composer, [$tooNew, $fine]);

        $this->assertCount(1, $platformWarnings);
        $this->assertSame('symfony/console', $platformWarnings[0]['package']);
        $this->assertSame('>=8.2', $platformWarnings[0]['requiresPhp']);
    }

    public function test_platform_warnings_fall_back_to_the_require_php_floor(): void
    {
        $composer = $this->composerWithPlatform(platformPhp: null, requirePhp: '^8.1');

        $tooNew = $this->package('symfony/console', '8.0.0');
        $tooNew->setRequires(['php' => $this->link('symfony/console', 'php', '>=8.2')]);

        $fine = $this->package('psr/log', '3.0.0');
        $fine->setRequires(['php' => $this->link('psr/log', 'php', '^8.1')]);

        $platformWarnings = $this->platformWarnings($composer, [$tooNew, $fine]);

        $this->assertCount(1, $platformWarnings);
        $this->assertSame('symfony/console', $platformWarnings[0]['package']);
    }

    public function test_platform_warnings_are_silent_without_a_php_floor(): void
    {
        $composer = $this->composerWithPlatform(platformPhp: null);

        $package = $this->package('symfony/console', '8.0.0');
        $package->setRequires(['php' => $this->link('symfony/console', 'php', '>=8.2')]);

        $this->assertSame([], $this->platformWarnings($composer, [$package]));
    }

    public function test_platform_warnings_report_an_aliased_package_once(): void
    {
        $composer = $this->composerWithPlatform(platformPhp: '8.1.0');

        $package = $this->package('acme/lib', 'dev-main');
        $package->setRequires(['php' => $this->link('acme/lib', 'php', '>=8.2')]);

        $platformWarnings = $this->platformWarnings($composer, [new AliasPackage($package, '2.9999999.9999999.9999999-dev', '2.x-dev'), $package]);

        $this->assertCount(1, $platformWarnings);
    }

    public function test_updated_versions_diffs_the_scanned_packages_against_the_fresh_install(): void
    {
        $scan = new ScanResult([
            $this->vulnerability('vendor/moved', '1.0.0', '<1.1.0'),
            $this->vulnerability('vendor/stuck', '2.0.0', '<3.0.0'),
        ], []);

        $method = new ReflectionMethod(FixCommand::class, 'updatedVersions');
        $updated = $method->invoke(new FixCommand(), $scan, [
            $this->package('vendor/moved', '1.1.0'),
            $this->package('vendor/stuck', '2.0.0'),
        ]);

        $this->assertSame([
            ['package' => 'vendor/moved', 'from' => '1.0.0', 'to' => '1.1.0'],
        ], $updated);
    }

    private function plan(RootPackage $root, array $published, array $installed, array $vulnerabilities, bool $force = false): FixPlan
    {
        $repositoryManager = $this->createMock(RepositoryManager::class);
        $repositoryManager->method('getRepositories')->willReturn([new ArrayRepository($published)]);

        $composer = new Composer();
        $composer->setConfig(new Config(false));
        $composer->setPackage($root);
        $composer->setRepositoryManager($repositoryManager);
        $composer->setEventDispatcher(new EventDispatcher($composer, new NullIO()));

        $method = new ReflectionMethod(FixCommand::class, 'plan');

        return $method->invoke(new FixCommand(), $composer, new ScanResult($vulnerabilities, []), $installed, $force);
    }

    private function classifySkip(
        Vulnerability $vulnerability,
        array $candidates,
        array $allowedByDependents,
        array $published,
        string $minimumStability = 'stable',
    ): SkippedFix {
        $repoSet = new RepositorySet($minimumStability);
        $repoSet->addRepository(new ArrayRepository($published));

        $method = new ReflectionMethod(FixCommand::class, 'classifySkip');

        return $method->invoke(new FixCommand(), $repoSet, $vulnerability, $candidates, $allowedByDependents);
    }

    private function installableVersions(array $config, array $published): array
    {
        $composer = new Composer();
        $composer->setConfig(new Config(false));
        $composer->getConfig()->merge(['config' => $config]);
        $composer->setPackage(new RootPackage('root/root', '1.0.0.0', '1.0.0'));
        $composer->setEventDispatcher(new EventDispatcher($composer, new NullIO()));

        $repoSet = new RepositorySet('stable');
        $repoSet->addRepository(new ArrayRepository($published));

        $method = new ReflectionMethod(FixCommand::class, 'installableVersions');
        $installable = $method->invoke(new FixCommand(), $repoSet, $composer, ['vendor/pkg']);

        return array_map(fn (PackageInterface $package) => $package->getPrettyVersion(), $installable['vendor/pkg']);
    }

    private function platformWarnings(Composer $composer, array $installed): array
    {
        $method = new ReflectionMethod(FixCommand::class, 'platformWarnings');

        return $method->invoke(new FixCommand(), $composer, $installed);
    }

    private function composerWithPlatform(?string $platformPhp, ?string $requirePhp = null): Composer
    {
        $config = new Config(false);

        if ($platformPhp !== null) {
            $config->merge(['config' => ['platform' => ['php' => $platformPhp]]]);
        }

        $root = new RootPackage('root/root', '1.0.0.0', '1.0.0');

        if ($requirePhp !== null) {
            $root->setRequires(['php' => $this->link('root/root', 'php', $requirePhp)]);
        }

        $composer = new Composer();
        $composer->setConfig($config);
        $composer->setPackage($root);

        return $composer;
    }

    private function rootRequiring(string $name, string $constraint): RootPackage
    {
        $root = new RootPackage('root/root', '1.0.0.0', '1.0.0');
        $root->setRequires([$name => $this->link('root/root', $name, $constraint)]);

        return $root;
    }

    private function vulnerability(string $name, string $installed, string $affected): Vulnerability
    {
        $parser = new VersionParser();

        $advisory = new SecurityAdvisory(
            $name,
            'ADVISORY-1',
            $parser->parseConstraints($affected),
            'Test advisory',
            [['name' => 'test', 'remoteId' => '1']],
            new DateTimeImmutable(),
        );

        return new Vulnerability($this->package($name, $installed), [$advisory]);
    }

    private function link(string $source, string $target, string $constraint): Link
    {
        return new Link($source, $target, (new VersionParser())->parseConstraints($constraint), Link::TYPE_REQUIRE, $constraint);
    }

    private function composer(InstalledArrayRepository $localRepo, Locker $locker): Composer
    {
        $repositoryManager = $this->createMock(RepositoryManager::class);
        $repositoryManager->method('getLocalRepository')->willReturn($localRepo);

        $composer = new Composer();
        $composer->setRepositoryManager($repositoryManager);
        $composer->setLocker($locker);

        return $composer;
    }

    private function installedPackages(Composer $composer): array
    {
        $method = new ReflectionMethod(FixCommand::class, 'installedPackages');

        return $method->invoke(new FixCommand(), $composer);
    }

    private function package(string $name, string $version = '1.0.0', ?string $released = null): Package
    {
        $package = new Package($name, (new VersionParser())->normalize($version), $version);

        if ($released !== null) {
            $package->setReleaseDate(new DateTimeImmutable($released));
        }

        return $package;
    }
}
