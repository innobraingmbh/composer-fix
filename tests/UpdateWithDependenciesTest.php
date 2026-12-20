<?php

namespace Innobrain\ComposerFix\Tests;

use Composer\Factory;
use Composer\Installer;
use Composer\IO\BufferIO;
use Composer\IO\NullIO;
use Composer\Util\Filesystem;
use Composer\Util\Platform;
use Innobrain\ComposerFix\FixCommand;
use PHPUnit\Framework\Attributes\WithoutErrorHandler;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use Symfony\Component\Console\Input\ArrayInput;

final class UpdateWithDependenciesTest extends TestCase
{
    private string $project;

    private string $originalWorkingDirectory;

    /** @var array<string, string|false> */
    private array $originalEnvironment = [];

    protected function setUp(): void
    {
        $this->originalWorkingDirectory = (string) getcwd();
        $this->project = sys_get_temp_dir().'/composer-fix-'.bin2hex(random_bytes(4));

        mkdir($this->project, 0777, true);
        chdir($this->project);

        $this->setEnvironment('COMPOSER_HOME', $this->project.'/.home');
        $this->setEnvironment('COMPOSER_CACHE_DIR', $this->project.'/.cache');
    }

    protected function tearDown(): void
    {
        chdir($this->originalWorkingDirectory);

        foreach ($this->originalEnvironment as $name => $value) {
            if ($value === false) {
                Platform::clearEnv($name);
            } else {
                Platform::putEnv($name, $value);
            }
        }

        (new Filesystem())->removeDirectory($this->project);
    }

    // Composer silences its own file warnings through error_reporting, which PHPUnit's handler reports anyway.
    #[WithoutErrorHandler]
    public function test_run_update_also_updates_only_the_dependencies_the_safe_version_needs(): void
    {
        $this->lock(['vendor/pkg' => '1.0.0', 'vendor/dep' => '1.0.0', 'vendor/other' => '1.0.0']);
        $this->writeComposerJson(['vendor/pkg' => '^1.1']);

        [$exitCode, $output] = $this->dryRunUpdate(['vendor/pkg']);

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('also updating the dependencies they need', $output);
        $this->assertStringContainsString('vendor/dep (1.0.0 => 1.1.0)', $output);
        $this->assertStringContainsString('vendor/pkg (1.0.0 => 1.1.0)', $output);
        $this->assertStringNotContainsString('vendor/other (1.0.0 => 1.1.0)', $output);
    }

    #[WithoutErrorHandler]
    public function test_run_update_leaves_dependencies_alone_when_the_locked_ones_fit(): void
    {
        $this->lock(['vendor/pkg' => '1.0.0', 'vendor/dep' => '1.1.0', 'vendor/other' => '1.0.0']);
        $this->writeComposerJson(['vendor/pkg' => '^1.1']);

        [$exitCode, $output] = $this->dryRunUpdate(['vendor/pkg']);

        $this->assertSame(0, $exitCode);
        $this->assertStringNotContainsString('also updating', $output);
        $this->assertStringContainsString('vendor/pkg (1.0.0 => 1.1.0)', $output);
    }

    /**
     * @param  list<string>  $allowList
     * @return array{int, string}
     */
    private function dryRunUpdate(array $allowList): array
    {
        $command = new FixCommand();
        $io = new BufferIO();

        $exitCode = (new ReflectionMethod(FixCommand::class, 'runUpdate'))->invoke(
            $command,
            new ArrayInput([], $command->getDefinition()),
            $io,
            Factory::create(new NullIO(), null, true),
            $allowList,
            true,
        );

        return [$exitCode, $io->getOutput()];
    }

    /**
     * @param  array<string, string>  $versions
     */
    private function lock(array $versions): void
    {
        $this->writeComposerJson($versions);

        Installer::create(new NullIO(), Factory::create(new NullIO(), null, true))
            ->setUpdate(true)
            ->setInstall(false)
            ->setAudit(false)
            ->run();
    }

    /**
     * @param  array<string, string>  $require
     */
    private function writeComposerJson(array $require): void
    {
        file_put_contents('composer.json', json_encode([
            'require' => $require,
            'repositories' => [
                ['packagist.org' => false],
                ['type' => 'package', 'package' => [
                    ['name' => 'vendor/pkg', 'version' => '1.0.0', 'type' => 'metapackage', 'require' => ['vendor/dep' => '^1.0', 'vendor/other' => '^1.0']],
                    ['name' => 'vendor/pkg', 'version' => '1.1.0', 'type' => 'metapackage', 'require' => ['vendor/dep' => '^1.1', 'vendor/other' => '^1.0']],
                    ['name' => 'vendor/dep', 'version' => '1.0.0', 'type' => 'metapackage'],
                    ['name' => 'vendor/dep', 'version' => '1.1.0', 'type' => 'metapackage'],
                    ['name' => 'vendor/other', 'version' => '1.0.0', 'type' => 'metapackage'],
                    ['name' => 'vendor/other', 'version' => '1.1.0', 'type' => 'metapackage'],
                ]],
            ],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    private function setEnvironment(string $name, string $value): void
    {
        $this->originalEnvironment[$name] = getenv($name);

        Platform::putEnv($name, $value);
    }
}
