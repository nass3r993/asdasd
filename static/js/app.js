const JWT_SECRET = "pass123";
const apiUrl = "/api";

function logout(e) {
    if (e) {
        e.preventDefault();
    }
    
    localStorage.removeItem('token');
    
    window.location.href = '/logout';
    
    return false;
}

document.addEventListener('DOMContentLoaded', function() {
    if (window.location.pathname === '/' || window.location.pathname === '/login') {
        localStorage.removeItem('token');
    }
    
    const token = localStorage.getItem('token');
    const publicPaths = ['/login', '/register', '/', '/about', '/features', '/pricing', '/contact', '/faq'];
    
    if (!token && !publicPaths.includes(window.location.pathname)) {
        window.location.href = '/login';
        return;
    }
    
    const path = window.location.pathname;
    const navMap = {
        '/dashboard': 'nav-dashboard',
        '/create-task': 'nav-create-task',
        '/import': 'nav-import',
        '/profile': 'nav-profile',
        '/history': 'nav-history'
    };
    
    Object.keys(navMap).forEach(route => {
        if (path === route || path.startsWith(route + '/')) {
            const navId = navMap[route];
            const navElement = document.getElementById(navId);
            if (navElement) {
                navElement.classList.add('active');
            }
        }
    });
});
