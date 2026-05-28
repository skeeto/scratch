! Mandelbrot set renderer in Fortran 2003 with OpenMP
!   $ gfortran -std=f2003 -fopenmp -O3 -ffast-math mandelbrot.f90
!   $ ./a.out >mandelbrot.pgm
program mandelbrot
    implicit none

    real, parameter :: xmin = -2.5, xmax = +1.5
    real, parameter :: ymin = -1.5, ymax = +1.5
    real, parameter :: step = 0.0025
    integer, parameter :: width  = int((xmax - xmin) / step)
    integer, parameter :: height = int((ymax - ymin) / step)
    integer, parameter :: iterations = 255

    integer :: i, x, y
    integer, allocatable :: k(:, :)
    complex :: z, c

    allocate(k(width, height))

    ! Compute the Mandelbrot set, one pixel column per loop iteration
    !$omp parallel do private(x, y, i, z, c)
    do y = 1, height
        do x = 1, width
            c = cmplx((x - 1)*step + xmin, (y - 1)*step + ymin)
            z = 0
            k(x, y) = 0
            do i = 1, iterations
                z = z**2 + c
                if (abs(z) < 2) k(x, y) = k(x, y) + 1
            end do
        end do
    end do
    !$omp end parallel do

    ! Render Netpbm grayscale image
    print '(a/2i10/i4)', 'P2', width, height, iterations
    print *, int(((real(k) / iterations) ** 0.5) * iterations)
end program
