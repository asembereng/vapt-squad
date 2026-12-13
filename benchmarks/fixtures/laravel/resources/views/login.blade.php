<!-- vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it. -->
<form method="POST" action="/login">
    <input type="hidden" name="_token" value="{{ csrf_token() }}">
    <input name="email" type="email" value="{{ old('email') }}">
    <input name="password" type="password">
    <button type="submit">Sign in</button>
    @error('email')<p>{{ $message }}</p>@enderror
</form>
