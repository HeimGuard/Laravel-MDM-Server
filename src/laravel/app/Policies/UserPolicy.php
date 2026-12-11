<?php

namespace App\Policies;

use App\Models\User;

/** Users are managed by system admins only (APP_SYSTEM_ADMINS). */
class UserPolicy
{
    public function viewAny(User $user): bool
    {
        return $this->isSystemAdmin($user);
    }

    public function view(User $user, User $model): bool
    {
        return $this->isSystemAdmin($user);
    }

    public function create(User $user): bool
    {
        return $this->isSystemAdmin($user);
    }

    public function update(User $user, User $model): bool
    {
        return $this->isSystemAdmin($user);
    }

    public function delete(User $user, User $model): bool
    {
        return $this->isSystemAdmin($user);
    }

    private function isSystemAdmin(User $user): bool
    {
        return (bool) ($user->isSystemAdmin ?? false);
    }
}
